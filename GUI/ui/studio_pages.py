"""Custos Studio V3.7 presentation. Production state and commands live in MainWindow."""
from __future__ import annotations

import math
import platform
import html
import re

import psutil
from GUI.services.elevated_collector import is_windows_administrator
from typing import Any

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QPointF, QRectF, QSize, QTimer, Qt
from PySide6.QtGui import (
    QColor,
    QFont,
    QPainter,
    QPen,
    QTextBlockFormat,
    QTextCharFormat,
    QTextCursor,
    QTextOption,
)
from PySide6.QtWidgets import (
    QApplication, QBoxLayout, QCheckBox, QComboBox, QDialog, QFrame,
    QGraphicsOpacityEffect, QHBoxLayout, QLabel, QMenu, QPlainTextEdit,
    QProgressBar, QScrollArea, QSizePolicy, QSplitter,
    QStackedWidget, QTabWidget, QVBoxLayout, QWidget,
    QTextBrowser,
)

from GUI.ui.components import (
    ActivityTimeline, EmptyState, MetricCard, NotificationToast, ProfileCard,
    RecordDetailsPanel, ResourceChart, StatusBadge, StatusPill,
)
from GUI.ui.design_tokens import GRAPHITE, LIGHT, Palette, SAMPLE_INTERVAL_MS
from GUI.ui.studio_widgets import Grid, box, button, fold_icon, label, panel, put, row, search


class MonitorActivityResizeHandle(QFrame):
    def __init__(self, resize_activity, activity_height) -> None:
        super().__init__()
        self.setObjectName("monitorActivityResizeHandle")
        self.setFrameShape(QFrame.Shape.HLine)
        self.setFrameShadow(QFrame.Shadow.Sunken)
        self.setFixedHeight(6)
        self.setCursor(Qt.CursorShape.SplitVCursor)
        self.setAccessibleName("Resize artifact table and Run Activity height")
        self.setToolTip("Drag to resize the artifact table and Run Activity panels")
        self._resize_activity = resize_activity
        self._activity_height = activity_height
        self._drag_start_y: int | None = None
        self._drag_start_height = 0

    def mousePressEvent(self, event: Any) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag_start_y = event.globalPosition().toPoint().y()
            self._drag_start_height = self._activity_height()
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event: Any) -> None:
        if self._drag_start_y is not None:
            delta = event.globalPosition().toPoint().y() - self._drag_start_y
            self._resize_activity(self._drag_start_height + delta)
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event: Any) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag_start_y = None
            event.accept()
            return
        super().mouseReleaseEvent(event)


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
    FIELD_HEADINGS = ("What it collects", "Source", "Output", "Requirements")

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMaximumHeight(self.HEIGHT_LIMIT)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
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
        char_format.setFontWeight(QFont.Weight.DemiBold)
        for index, heading in enumerate(self.FIELD_HEADINGS):
            cursor = self.document().find(heading)
            if not cursor.isNull():
                cursor.mergeCharFormat(char_format)
                heading_format = QTextBlockFormat(cursor.blockFormat())
                heading_format.setBottomMargin(6)
                cursor.setBlockFormat(heading_format)
                content = cursor.block().next()
                while content.isValid() and content.text() not in self.FIELD_HEADINGS:
                    content = content.next()
                previous = content.previous() if content.isValid() else self.document().lastBlock()
                if previous.isValid():
                    section_format = QTextBlockFormat(previous.blockFormat())
                    section_format.setBottomMargin(14 if index < len(self.FIELD_HEADINGS) - 1 else 0)
                    QTextCursor(previous).setBlockFormat(section_format)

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


class CatalogueDetailsBrowser(QTextBrowser):
    FIELD_LINE = re.compile(r"^([A-Za-z][A-Za-z0-9 _()/.-]{0,47}):\s*(.*)$")

    def __init__(self, object_name: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName(object_name)
        self.setReadOnly(True)
        self.setOpenLinks(False)
        self.setOpenExternalLinks(False)
        self.setLineWrapMode(QTextBrowser.LineWrapMode.WidgetWidth)
        self.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        self.document().setDocumentMargin(4)

    def set_formatted_text(self, text: str, headings: tuple[str, ...]) -> None:
        sections: list[tuple[str, list[str]]] = []
        current_heading = ""
        current_lines: list[str] = []
        for line in text.splitlines():
            candidate = line.strip()
            if candidate in headings:
                if current_heading:
                    sections.append((current_heading, current_lines))
                current_heading = candidate
                current_lines = []
            elif current_heading:
                current_lines.append(line)
        if current_heading:
            sections.append((current_heading, current_lines))

        rendered = ["<html><body style='margin:0'>"]
        for index, (heading, lines) in enumerate(sections):
            top_margin = 0 if index == 0 else 12
            rendered.append(
                f"<p style='margin:{top_margin}px 0 5px 0;font-weight:600'>"
                f"{html.escape(heading)}</p>"
            )
            paragraphs: list[str] = []
            bullets: list[str] = []

            def flush_paragraph() -> None:
                if paragraphs:
                    rendered.append(
                        "<p style='margin:0 0 7px 0;line-height:1.35'>"
                        + "<br>".join(paragraphs)
                        + "</p>"
                    )
                    paragraphs.clear()

            def flush_bullets() -> None:
                if bullets:
                    rendered.append(
                        "<ul style='margin:0 0 8px 0;padding-left:20px'>"
                        + "".join(
                            f"<li style='margin:0 0 3px 0'>{item}</li>"
                            for item in bullets
                        )
                        + "</ul>"
                    )
                    bullets.clear()

            for line in lines:
                value = line.strip()
                if not value:
                    flush_paragraph()
                    flush_bullets()
                    continue
                if value.startswith("- "):
                    flush_paragraph()
                    bullets.append(html.escape(value[2:]))
                    continue
                flush_bullets()
                field = self.FIELD_LINE.match(value)
                if field:
                    flush_paragraph()
                    paragraphs.append(
                        f"<b>{html.escape(field.group(1))}:</b> "
                        f"{html.escape(field.group(2))}"
                    )
                    flush_paragraph()
                else:
                    paragraphs.append(html.escape(value))
            flush_paragraph()
            flush_bullets()
        rendered.append("</body></html>")
        self.setHtml("".join(rendered))


class GraphIntervalComboBox(QComboBox):
    def paintEvent(self, event: Any) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        color = self.palette().color(self.foregroundRole())
        painter.setPen(QPen(color, 1.7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        center = QPointF(self.width() - 17, self.height() / 2)
        painter.drawLine(
            QPointF(center.x() - 4, center.y() - 2),
            QPointF(center.x(), center.y() + 2),
        )
        painter.drawLine(
            QPointF(center.x(), center.y() + 2),
            QPointF(center.x() + 4, center.y() - 2),
        )
        painter.end()


class OutcomeDonut(QFrame):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMinimumSize(300, 124)
        self._counts = {
            "Successful": 0,
            "Partial": 0,
            "Failed": 0,
            "Cancelled": 0,
            "Skipped": 0,
            "Blocked": 0,
        }
        self._palette: Palette | None = None

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton and self.rect().contains(event.pos()):
            self.window()._browse_latest_run()

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key_Return, Qt.Key_Space):
            self.window()._browse_latest_run()
        else:
            super().keyPressEvent(event)

    def set_counts(self, counts: dict[str, int], palette: Palette | None = None) -> None:
        self._counts = {key: max(0, int(counts.get(key, 0))) for key in self._counts}
        if palette is not None:
            self._palette = palette
        self.update()

    def set_palette(self, palette: Palette) -> None:
        self._palette = palette
        self.update()


    COLORS = {"Successful": "#10957f", "Partial": "#ed694b", "Cancelled": "#64748B",
              "Failed": "#cc3852", "Skipped": "#7C3AED", "Blocked": "#d39631"}

    def paintEvent(self, event):
        total = sum(self._counts.values())
        if not total:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        cx, cy = self.width() / 2, self.height() / 2
        angle = -90
        sides = {-1: [], 1: []}
        muted = QColor(self._palette.muted)
        names = list(self._counts)
        for name in names[1:] + names[:1]:
            count = self._counts[name]
            if not count:
                continue
            color = QColor(self.COLORS[name])
            span = count * 360 / total
            mid = math.radians(angle + span / 2)
            u, v = math.cos(mid), math.sin(mid)
            big = name == "Partial" and count < total
            radius, offset = (44, 4) if big else (40, 0)
            painter.setPen(QPen(color, 23 if big else 15, Qt.SolidLine, Qt.FlatCap))
            painter.drawArc(QRectF(cx + offset*u - radius, cy + offset*v - radius,
                                   2*radius, 2*radius), round(-angle*16), -round(span*16))
            angle += span
            sides[1 if u >= 0 else -1].append((v, u, name, count, color, radius + offset))
        for sign, items in sides.items():
            spacing = min(42, (self.height() - 40) / max(1, len(items) - 1))
            for i, (v, u, name, count, color, radius) in enumerate(sorted(items)):
                y = cy + ((i - (len(items) - 1) / 2) * spacing if len(items) > 1 else v * 35)
                point = QPointF(cx + radius*u, cy + radius*v)
                corner = QPointF(cx + sign*55, y)
                painter.setPen(QPen(muted, 1))
                painter.drawLine(point, corner)
                painter.drawLine(corner, QPointF(cx + sign*70, y))
                painter.setBrush(Qt.white)
                painter.setPen(QPen(color, 2))
                painter.drawEllipse(point, 4, 4)
                x = cx + 74 if sign > 0 else cx - 149
                align = Qt.AlignLeft if sign > 0 else Qt.AlignRight
                painter.setPen(self.palette().windowText().color())
                painter.setFont(QFont("Segoe UI", 11, QFont.Bold))
                painter.drawText(QRectF(x, y - 20, 75, 21), align, str(count))
                painter.setPen(muted)
                painter.setFont(QFont("Segoe UI", 9))
                painter.drawText(QRectF(x, y, 75, 20), align, name)
        painter.end()


class StudioPages:
    def _build_shell(self):
        QApplication.instance().setStyle("Fusion")
        self.setWindowTitle("Custos Forensic Suite")
        self.setMinimumSize(640, 350)
        self.resize(1380, 860)
        self.sidebar = box(False, (13, 12, 13, 10), 3, "side")
        self.sidebar.setFixedWidth(218)
        self.brand_icon = label()
        self.brand_icon.setFixedSize(38, 38)
        self.brand_text = label("Custos", "brand")
        put(self.sidebar, row(self.brand_icon, self.brand_text, 1))
        scroll = QScrollArea()
        scroll.setObjectName("navScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        navigation = box(False, 0, 3, "navigation")
        scroll.setWidget(navigation)
        put(self.sidebar, (scroll, 1))
        self.nav_buttons = {}
        self._nav_group_labels = []
        for group, entries in self.NAV_GROUPS:
            if group:
                heading = label(group, "group")
                self._nav_group_labels.append(heading)
                put(navigation, heading)
            for name, caption, key, icon in entries:
                entry = button(caption, name, "nav", lambda key=key: self.navigate(key))
                entry.setProperty("navText", caption)
                entry.setProperty("iconName", icon)
                entry.setIconSize(QSize(18, 18))
                entry.setAccessibleName(caption)
                entry.setToolTip(caption)
                entry.setCheckable(True)
                self.nav_buttons[key] = entry
                if group:
                    put(navigation, entry)
        put(navigation, 1)
        self.collapse_button = button("", "btnCollapseSidebar", "fold")
        self.collapse_button.setFixedSize(38, 34)
        self.collapse_button.setIconSize(QSize(24, 20))
        self.sidebar_footer = put(box(True, 0, 4), (self.nav_buttons["about"], 1), self.collapse_button)
        put(self.sidebar, self.nav_buttons["settings"], self.nav_buttons["help"], self.sidebar_footer)
        self.case_select_button = button("Choose a case", "btnOpenCase", "casePick")
        self.case_select_button.setAccessibleName("Active case")
        self.case_select_button.setFixedWidth(266)
        self.readiness_button = button("Readiness", "btnCheckReadiness", "chip")
        self.readiness_button.setMinimumHeight(34)
        self.readiness_button.setMinimumWidth(100)
        self.command_button = button("Find a page     Ctrl+K", "btnCommandPalette")
        self.theme_button = button("Light", "themeMenuButton", "casePick")
        self.live_button = button("", "btnLiveProgress", "link", lambda: self.navigate("monitor"))
        self.live_button.hide()
        top = put(box(True, (21, 11, 21, 11), 10, "top"), self.case_select_button,
                  self.readiness_button, self.live_button, 1, self.command_button, self.theme_button)
        self.stack = QStackedWidget()
        self.pages, self.page_title_widgets = {}, {}
        for key in self.nav_buttons:
            page = getattr(self, "_build_" + key)()
            self.pages[key] = page
            self.stack.addWidget(page)
        content = put(box(False, 0, 0), top, (self.stack, 1))
        self.setCentralWidget(put(box(True, 0, 0), self.sidebar, (content, 1)))
        self.toast = NotificationToast(self)
        self._resource_timer = QTimer(self)
        self._resource_timer.setInterval(SAMPLE_INTERVAL_MS)
        self._resource_timer.timeout.connect(self._sample_resources)
        if self.screen().availableGeometry().width() >= 900:
            self.setWindowState(self.windowState() | Qt.WindowMaximized)
        else:
            self.resize(self.screen().availableGeometry().size())

    def closeEvent(self, event):
        if self.current_process is not None or self._prerequisite_process is not None:
            self.navigate("monitor")
            self._success("Finish or cancel the active run before closing Custos.")
            event.ignore()
            return
        super().closeEvent(event)
        if event.isAccepted():
            self._resource_timer.stop()
            self._reader.invalidate()
            self._batch_timer.stop()

    def _page(self, title, description=""):
        page = box(False, 0, 0)
        page.setProperty("pageTitle", title)
        page.setAccessibleDescription(description or title)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        body = box(False, (23, 17, 23, 20), 14, "body")
        body.setMinimumWidth(594)
        self.page_title_widgets[title] = label(title, "title")
        self._head = row(self.page_title_widgets[title], 1)
        self._head.setMinimumHeight(34)
        put(body, self._head)
        scroll.setWidget(body)
        put(page, scroll)
        return page, body

    def _sync_sidebar(self):
        small = self._sidebar_collapsed
        self.sidebar.setFixedWidth(66 if small else 218)
        self._fit_header()
        self.brand_text.setVisible(not small)
        for group in self._nav_group_labels:
            group.setVisible(not small)
        self.sidebar_footer.layout().setDirection(QBoxLayout.TopToBottom if small else QBoxLayout.LeftToRight)
        for entry in self.nav_buttons.values():
            entry.setText("" if small else entry.property("navText"))
            entry.setStyleSheet("text-align:center;padding:7px 0;" if small else "")
        caption = "Expand sidebar" if small else "Collapse sidebar"
        self.collapse_button.setToolTip(caption)
        self.collapse_button.setAccessibleName(caption)
        self.collapse_button.setIcon(fold_icon(small, self._palette is not LIGHT,
                                              self._palette.navigation_text, self._palette is GRAPHITE))

    def toggle_sidebar(self):
        self._sidebar_collapsed = not self._sidebar_collapsed
        self._sync_sidebar()

    def _fit_header(self):
        available = self.width() - self.sidebar.width()
        self.command_button.setText("Ctrl+K" if available < 640 else "Find a page     Ctrl+K")
        self.command_button.setToolTip("Find a page or action (Ctrl+K)")
        progress = 0 if self.live_button.isHidden() else self.live_button.sizeHint().width() + 10
        remaining = available - self.theme_button.sizeHint().width() - self.command_button.sizeHint().width() - progress - 82
        self.readiness_button.setVisible(remaining >= 250)
        if not self.readiness_button.isHidden():
            remaining -= self.readiness_button.sizeHint().width()
        self.case_select_button.setFixedWidth(max(85, min(266, remaining)))
        self._refresh_case_selector()
        if hasattr(self, "monitor_scroll"):
            self.monitor_scroll.setHorizontalScrollBarPolicy(
                Qt.ScrollBarAsNeeded if available < 640 else Qt.ScrollBarAlwaysOff)

    def _plots(self):
        strip = box(True, 0, 12)
        charts = {
            "cpu": ResourceChart("CPU utilisation", "cpu", "%", (0, 100)),
            "memory": ResourceChart("Memory used", "memory", "%", (0, 100)),
            "disk": ResourceChart("Free space", "disk", " GiB"),
        }
        for chart in charts.values():
            chart.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
            put(strip, (chart, 1))
        strip.setMinimumHeight(155)
        strip.setMaximumHeight(182)
        return strip, charts

    def _build_dashboard(self):
        page, body = self._page("Dashboard")
        put(self._head, button("New case", "btnCreateCase"),
            button("Plan acquisition", "btnDashboardPlanAcquisition", "primary"))
        self.dashboard_case_status = label("", "tag")
        self.dashboard_case_name = label("No active case", "section", True)
        self.dashboard_case_reference = label("", "mut", True)
        active = panel(row(label("ACTIVE CASE", "mut"), 1, self.dashboard_case_status),
                       self.dashboard_case_name, self.dashboard_case_reference,
                       row(button("View cases", "btnDashboardViewCases", "link"),
                           button("View history", "btnDashboardRunHistory", "link"), 1))
        self.dashboard_latest_summary = label("", "latestAcquisitionValue")
        self.dashboard_duration = label("", "latestAcquisitionValue")
        self.dashboard_total = label("", "latestAcquisitionTotal")
        for value in (self.dashboard_latest_summary, self.dashboard_duration, self.dashboard_total):
            value.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            value.setWordWrap(True)
        total_font = QFont(self.dashboard_total.font())
        total_font.setWeight(QFont.Weight.DemiBold)
        self.dashboard_total.setFont(total_font)
        self.dashboard_acquisition_info = box(False, (0, 0, 2, 0), 8)
        self.dashboard_acquisition_info.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Preferred,
        )
        label_width = self.dashboard_acquisition_info.fontMetrics().horizontalAdvance(
            "Acquisition profile"
        ) + 8
        self.dashboard_acquisition_info.setMinimumWidth(label_width + 48)
        for caption, value in (
            ("Acquisition profile", self.dashboard_latest_summary),
            ("Duration", self.dashboard_duration),
            ("Total artifacts", self.dashboard_total),
        ):
            caption_label = label(caption, "mut")
            caption_label.setMinimumWidth(label_width)
            caption_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            info_row = row(caption_label, (value, 1))
            self.dashboard_acquisition_info.layout().addWidget(info_row)
        self.dashboard_outcome_chart = OutcomeDonut()
        self.dashboard_outcome_chart.setCursor(Qt.PointingHandCursor)
        self.dashboard_outcome_chart.setToolTip("Browse files from this acquisition")
        self.dashboard_outcome_chart.setAccessibleName("Latest acquisition results")
        self.dashboard_outcome_chart.setFocusPolicy(Qt.StrongFocus)
        self.dashboard_outcome_legend = box(True, 0, 8)
        self.dashboard_outcome_legend_layout = self.dashboard_outcome_legend.layout()
        self.dashboard_outcome_empty = label("No runs for this case. Choose a profile to review a plan.", "mut", True)
        latest = put(box(False, (15, 9, 15, 10), 3, "panel"),
                     row(label("Latest acquisition", "section"), 1, self.dashboard_acquisition_info),
                     self.dashboard_outcome_chart, self.dashboard_outcome_legend, self.dashboard_outcome_empty)
        area = put(box(True, 0, 14), (active, 4), (latest, 7))
        area.setMinimumHeight(157)
        plots, self.dashboard_charts = self._plots()
        put(body, area, plots)
        self.dashboard_run_label = label("", "section")
        self.dashboard_run_detail = label("", "mut", True)
        self.dashboard_run_progress = QProgressBar()
        self.dashboard_run_link = button("Monitor run", "btnDashboardMonitorRun", "link")
        self.dashboard_run_panel = panel(row(self.dashboard_run_label, 1, self.dashboard_run_link),
                                         self.dashboard_run_detail, self.dashboard_run_progress)
        self.dashboard_run_panel.hide()
        self.dashboard_open_case_button = button("All cases", "btnDashboardOpenRecent", "link")
        self.recent_cases = Grid(["Case", "Reference", "Examiner", "Status", "Updated (UTC)"],
                                 [4, 1, 3, 2, 2], "listRecentCases")
        self.dashboard_cases_empty = EmptyState("folder", "No cases yet", "Create a case to begin.",
                                                button("Create case", "btnDashboardCreateEmptyCase", "primary"))
        recent = panel(row(label("Recent cases", "section"), 1, self.dashboard_open_case_button),
                       (self.recent_cases, 1), self.dashboard_cases_empty)
        put(body, self.dashboard_run_panel, (recent, 1))
        self.activity_timeline = ActivityTimeline("Application activity")
        self._context(self.recent_cases, [button("Refresh", "btnRefreshDashboard"),
                      button("Live host and storage", callback=self._host_details),
                      button("Application activity", callback=self._activity_dialog)])
        return page

    def _host_details(self):
        dialog = self._dialog("Live host and storage")
        destination, kind = self._resource_destination()
        try:
            access = "Administrator access verified" if is_windows_administrator() else "Administrator access unavailable"
        except Exception as exc:
            access = f"Administrator access could not be checked · {exc}"
        put(dialog, label(platform.node(), "section", True),
            label(f"{platform.platform()} · {platform.processor()}", "", True),
            label(f"{psutil.cpu_count()} logical CPUs · {psutil.virtual_memory().total / 1024**3:.1f} GiB RAM"),
            label(access, "mut", True),
            label(kind, "section"), label(str(destination), "mut", True))
        try:
            usage = psutil.disk_usage(str(destination))
            capacity = QProgressBar()
            capacity.setValue(round(usage.percent))
            capacity.setTextVisible(False)
            put(dialog, label(f"{usage.free / 1024**3:.1f} GiB free of {usage.total / 1024**3:.1f} GiB"), capacity)
        except OSError as exc:
            put(dialog, label(f"Storage unavailable · {exc}", "error", True))
        put(dialog, button("Close", callback=dialog.close))
        dialog.exec()
        dialog.deleteLater()

    def _activity_dialog(self):
        dialog = self._dialog("Application activity")
        put(dialog, self.activity_timeline, button("Close", callback=dialog.close))
        self.activity_timeline.show()
        dialog.exec()
        self.activity_timeline.setParent(self)
        self.activity_timeline.hide()
        dialog.deleteLater()

    def _dialog(self, title, width=600):
        dialog = QDialog(self)
        dialog.setWindowTitle("Custos Forensic Suite")
        dialog.resize(width, 100)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(24, 21, 24, 22)
        layout.setSpacing(12)
        put(dialog, label(title, "title", True))
        return dialog

    def _context(self, table, actions, filters=()):
        """Expose production commands on right click, Menu key and Shift+F10."""
        table.setContextMenuPolicy(Qt.CustomContextMenu)
        table.setAccessibleDescription("Right-click or press Shift+F10 for actions and filters.")
        for action in [*actions, *filters]:
            action.setParent(table)
            action.hide()

        def show_menu(point):
            menu = QMenu(table)
            for action in actions:
                item = menu.addAction(action.text())
                item.setEnabled(action.isEnabled())
                item.triggered.connect(action.click)
            for combo in filters:
                submenu = menu.addMenu(combo.accessibleName())
                for index in range(combo.count()):
                    item = submenu.addAction(combo.itemText(index))
                    item.setCheckable(True)
                    item.setChecked(combo.currentIndex() == index)
                    item.triggered.connect(lambda checked=False, i=index, target=combo: target.setCurrentIndex(i))
            menu.exec(table.viewport().mapToGlobal(point))
            menu.deleteLater()

        table.customContextMenuRequested.connect(show_menu)

    @staticmethod
    def _filter(name, options):
        combo = QComboBox()
        combo.setAccessibleName(name)
        combo.addItems(options)
        return combo

    def _listing(self, body, table, hint, name, *extra):
        query = search(name, hint)
        count = label("0 records", "mut")
        controls = row((query, 1), count, *extra)
        card = panel(controls, (table, 1))
        put(body, (card, 0 if table.records else 1))
        if table.records:
            details = RecordDetailsPanel()
            put(body, details, 1)
            return query, count, details
        return query, count, controls

    def _build_cases(self):
        page, body = self._page("Cases")
        put(self._head, button("+   Create case", "btnCaseCreate", "primary"))
        self.case_table = Grid(["Case name", "Reference", "Examiner", "Status", "Updated (UTC)"],
                               [4, 1, 3, 2, 2], "tableCases", records=True)
        self.case_search, self.case_count_label, self.case_record_details = self._listing(
            body, self.case_table, "Search cases, references or examiners", "editCaseSearch",
            button("Inspect case", "btnCaseOpen"))
        self.case_table.itemDoubleClicked.connect(lambda _: self.open_selected_case())
        self.case_empty = EmptyState("folder", "No matching cases", "Create a case or clear the current filters.",
                                     button("All statuses", callback=lambda: self.case_status_filter.setCurrentIndex(0)))
        body.layout().insertWidget(2, self.case_empty)
        self.case_status_filter = self._filter("Status", ["All statuses", "Open", "Closed"])
        self._context(self.case_table, [button("Edit", "btnCaseEdit"), button("Close case", "btnCaseClose"),
                     button("Reopen", "btnCaseReopen"), button("View history", "btnCaseHistory")],
                     [self.case_status_filter])
        return page

    def _artifact_grid(self, planning):
        table = Grid(["ID", "Artifact", "Prerequisite", "Plan status" if planning else "Readiness"],
                     [1, 6 if planning else 3, 2, 2],
                     "tableAcquisitionArtifacts" if planning else "tableCatalogue")
        table.setRowCount(len(self.registry.artifacts))
        for index, artifact in enumerate(self.registry.artifacts):
            code = artifact.artifact_id
            name = self._set_table_item(table, index, 1, artifact.name, code)
            name.setToolTip(f"{code} · {artifact.name}\n{self._artifact_category(code)}")
            reasons = [f"{key}: {self.prerequisite_service.dependency_reason(code, key)}"
                       for key in artifact.prerequisites]
            self._set_table_item(table, index, 2, ", ".join(artifact.prerequisites) or "—",
                                 code, "\n".join(reasons) or "No prerequisites")
            if planning:
                check = QCheckBox(code)
                check.setAccessibleName(f"Select {code} {artifact.name}")
                check.setObjectName(f"artifactCheck_{code}")
                check.setContentsMargins(12, 0, 0, 0)
                check.setToolTip(artifact.readiness_reason or artifact.name)
                self.artifact_checks[code] = check
                table.setCellWidget(index, 0, check)
            else:
                self._set_table_item(table, index, 0, code, code)
            table.setCellWidget(index, 3, StatusBadge())
        return table

    def _artifact_filters(self, table, name, status_options=None):
        categories = self._filter("Category", ["All categories", *self.CATEGORIES.keys(), "Other"])
        states = self._filter(
            "Check status",
            status_options or ["All check statuses", "Not checked", "Checking…", "Checked"],
        )
        actions = [button("Clear filters", name)]
        if table is self.artifact_table:
            actions.append(button("Add visible rows to Custom", callback=self._add_visible))
        self._context(table, actions, [categories, states])
        return categories, states

    def _build_acquisition(self):
        page, body = self._page("Acquisition")
        self.review_plan_button = button("Review plan", "btnReviewPlan", "primary")
        put(self._head, self.review_plan_button)
        self.profile_combo = self._filter("Profile", ["Quick", "Standard", "Custom"])
        self.profile_combo.setParent(page)
        self.profile_combo.hide()
        profiles = row()
        profiles.setFixedHeight(94)
        self.profile_buttons = {}
        for name, count, description, icon in (
            ("Quick", f"{len(self.registry.quick_ids)} artifacts", "Focused initial triage", "activity"),
            ("Standard", f"{len(self.registry.standard_ids)} artifacts", "Broad catalogue selection", "archive"),
            ("Custom", "Chosen selection", "Select specific artifacts", "filter"),
        ):
            tile = ProfileCard(name, count, description, icon)
            tile.clicked.connect(lambda checked=False, key=name: self._pick_profile(key))
            self.profile_buttons[name] = tile
            put(profiles, (tile, 1))
        self.selected_count = label("", "mut")
        self.selected_count.hide()
        put(profiles, self.selected_count)
        put(body, profiles)
        self.artifact_checks = {}
        self.artifact_table = self._artifact_grid(True)
        self.select_all_button = button("Select all", "btnSelectAll")
        self.clear_selection_button = button("Clear", "btnClearSelection")
        self.artifact_search, self.artifact_count_label, _ = self._listing(
            body, self.artifact_table, "Find an artifact by ID or name", "editArtifactSearch",
            self.select_all_button, self.clear_selection_button)
        self.category_combo, self.readiness_filter = self._artifact_filters(self.artifact_table, "btnClearArtifactFilters")
        self.artifact_empty = EmptyState("archive", "No matching artifacts", "Clear the search or filters.",
                                        button("Clear filters", callback=self._clear_artifact_filters))
        put(body, self.artifact_empty)
        summary_container = QFrame()
        summary_container.setObjectName("surfaceCard")
        self.acquisition_plan_panel = summary_container
        summary_container.setMinimumHeight(170)
        summary_layout = QVBoxLayout(summary_container)
        summary_layout.setContentsMargins(14, 12, 14, 12)
        summary_layout.setSpacing(8)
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
        action_layout.setContentsMargins(0, 4, 0, 0)
        action_layout.setSpacing(6)
        self.collect_prerequisite_button = button("Collect Prerequisite Artifacts", "btnCollectPrerequisites")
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
        self.start_acquisition_button = button("Start Acquisition", "btnStartAcquisition", "primary")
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

        summary_container.hide()
        put(body, summary_container)
        return page

    def _add_visible(self):
        if self.active_run_id or self._prerequisite_job_active:
            return
        for index, artifact in enumerate(self.registry.artifacts):
            if not self.artifact_table.isRowHidden(index):
                self.acquisition.profiles.set_custom(artifact.artifact_id, True)
        self.profile_combo.setCurrentText("Custom")
        self._profile_changed("Custom")

    def _pick_profile(self, name):
        if self.profile_combo.currentText() == name:
            self.profile_buttons[name].setChecked(True)
        else:
            self.profile_combo.setCurrentText(name)

    def _build_catalogue(self):
        page, body = self._page("Artifact Catalogue")
        self.catalogue_table = self._artifact_grid(False)
        self.catalogue_search, self.catalogue_count, _ = self._listing(
            body, self.catalogue_table, f"Search all {len(self.registry.artifacts)} registered artifacts",
            "editCatalogueSearch", button("View details", "btnCatalogueDetails", callback=self._inspect_artifact))
        self.catalogue_category, self.catalogue_readiness = self._artifact_filters(
            self.catalogue_table,
            "btnClearCatalogueFilters",
            ["All check statuses", "Unchecked", "Checked", "Pending",
             "Checked / Pending", "Unavailable", "Checking…"],
        )
        self.catalogue_empty = EmptyState("book", "No matching artifacts", "Clear the search or filters.",
                                         button("Clear filters", callback=self._clear_catalogue_filters))
        put(body, self.catalogue_empty)
        self.catalogue_table.itemDoubleClicked.connect(lambda _: self._inspect_artifact())
        self.catalogue_details = self._dialog("Artifact details")
        self.catalogue_detail_name = self.catalogue_details.findChild(QLabel, "title")
        self.catalogue_detail_status = StatusPill()
        self.catalogue_detail_description = CatalogueDetailTextEdit()
        self.catalogue_detail_description.setReadOnly(True)
        self.catalogue_readiness_notes = label("", "mut", True)
        self.catalogue_readiness_notes.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.catalogue_technical_text = CatalogueDetailsBrowser("textCatalogueTechnical")
        self.catalogue_technical_text.setMaximumHeight(240)
        self.catalogue_tabs = QTabWidget()
        self.catalogue_tabs.addTab(self.catalogue_detail_description, "Overview")
        self.catalogue_tabs.addTab(self.catalogue_technical_text, "Technical details")
        self.dependencies = box()
        dependency_scroll = QScrollArea()
        dependency_scroll.setWidgetResizable(True)
        dependency_scroll.setWidget(self.dependencies)
        self.catalogue_tabs.addTab(dependency_scroll, "Dependencies")
        self.output_info = CatalogueDetailsBrowser("textCatalogueOutput")
        self.catalogue_tabs.addTab(self.output_info, "Output information")
        self.add_custom = button("Add to custom", "btnAddCustom", "primary", self.catalogue_details.accept)
        put(self.catalogue_details, self.catalogue_tabs, self.catalogue_readiness_notes,
            row(self.catalogue_detail_status, 1, button("Close", callback=self.catalogue_details.reject), self.add_custom))
        return page

    def _inspect_artifact(self):
        table = self.catalogue_table
        if table.currentRow() < 0 or table.isRowHidden(table.currentRow()):
            first = next((i for i in range(table.rowCount()) if not table.isRowHidden(i)), None)
            if first is None:
                return
            table.selectRow(first)
        self._show_catalogue_details()
        code = table.item(table.currentRow(), 0).text()
        artifact = self.registry.by_id[code]
        self.catalogue_tabs.setCurrentIndex(0)
        self.output_info.set_formatted_text(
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
        self._populate_catalogue_dependencies(artifact)
        self.add_custom.setEnabled(not self.active_run_id and not self._prerequisite_job_active)
        result = self.catalogue_details.exec()
        self._mark_artifact_reviewed(code)
        if result == QDialog.DialogCode.Accepted and not self.active_run_id and not self._prerequisite_job_active:
            self.acquisition.profiles.set_custom(code, True)
            self.profile_combo.setCurrentText("Custom")
            self._profile_changed("Custom")
            self._clear_artifact_filters()
            self.navigate("acquisition")
            self.artifact_table.scrollToItem(self.artifact_table.item(self._artifact_table_rows[code], 1))

    def _open_dependency(self, key):
        self.catalogue_details.reject()
        self._clear_catalogue_filters()
        self.catalogue_table.selectRow(self._artifact_table_rows[key])
        QTimer.singleShot(0, self._inspect_artifact)

    def _build_outputs(self):
        page, body = self._page("Collected Artifacts")
        self.output_context = button("Choose case and run", "btnOutputContext", "chip")
        self.output_context.setMinimumHeight(34)
        put(self._head, self.output_context)
        self.output_picker = self._dialog("Browse recorded outputs")
        self.output_case_combo = self._filter("Browsed case", [])
        self.output_run_combo = self._filter("Browsed run", [])
        self.output_run_summary = label("", "mut", True)
        self.output_run_summary.setTextInteractionFlags(Qt.TextSelectableByMouse)
        put(self.output_picker, label("Case"), self.output_case_combo, label("Acquisition run"), self.output_run_combo,
            self.output_run_summary, row(button("Refresh", "btnRefreshOutputs"), 1,
            button("Done", role="primary", callback=self.output_picker.close)))
        self.output_context.clicked.connect(self.output_picker.exec)
        self.output_table = Grid(["ID", "File name", "Status", "Size", "Inspection"],
                                 [1, 4, 2, 1, 3], "tableOutputs", numeric=(3,), records=True)
        self.output_search, self.output_count_label, self.output_record_details = self._listing(
            body, self.output_table, "Search collected files", "editOutputSearch",
            button("Inspect file", "btnPreviewOutput"))
        self.output_table.itemDoubleClicked.connect(lambda _: self.preview_output())
        self.outputs_empty = EmptyState("layers", "No recorded files", "Choose a case and run or plan an acquisition.",
                                        button("Choose a profile", "btnOutputsGoAcquisition", "primary"))
        body.layout().insertWidget(2, self.outputs_empty)
        self._context(self.output_table, [button("Open folder", "btnOpenOutputFolder"),
                      button("Inspect file", callback=self.preview_output),
                      button("Copy file name", callback=self._copy_filename),
                      button("Copy path", "btnCopyOutputPath"),
                      button("Properties", callback=lambda: self.preview_output(properties=True)),
                      button("Refresh", callback=self.refresh_outputs)])

        return page

    def _copy_filename(self):
        output = self._selected_output()
        if output:
            QApplication.clipboard().setText(output.path.name)

    def _build_history(self):
        page, body = self._page("Acquisition History")
        self.history_table = Grid(["Case", "Profile", "Status", "Started (UTC)", "Run ID", "Outcomes"],
                                  [1, 1, 1, 2, 1, 4], "tableHistory", records=True)
        self.history_search, self.history_count_label, self.history_record_details = self._listing(
            body, self.history_table, "Search by case, profile or outcome", "editHistorySearch")
        self.history_empty = EmptyState("history", "No acquisition runs yet", "Review a plan to begin.",
                                        button("Choose a profile", "btnHistoryGoAcquisition", "primary"))
        body.layout().insertWidget(2, self.history_empty)
        self.history_table.itemSelectionChanged.connect(self._show_history_details)
        self.history_table.itemDoubleClicked.connect(lambda _: self.open_history_run())
        self._context(self.history_table, [button("Open run", "btnOpenHistoryRun"),
                      button("Open output", "btnOpenHistoryFolder"), button("Rerun selection", "btnRerunSelection"),
                      button("Collected files", callback=self._browse_history_run),
                      button("Compare runs", callback=self._compare_runs),
                      button("Copy run ID", "btnCopyRunId")])
        return page

    def _compare_runs(self):
        first = self._selected_history_run_id()
        if not first:
            return
        dialog = self._dialog("Compare recorded runs", 700)
        other = self._filter("Second run", [])
        for key, (run, case, _) in self._visible_history_runs.items():
            if key != first:
                other.addItem(f"{case.reference} · {run['profile']} · {run['created_at']} · {key}", key)
        detail = label("", "", True)
        detail.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)

        def describe(key):
            run, case, outcomes = self._visible_history_runs[key]
            elapsed = (self._duration_text(run["started_at"], run["completed_at"])
                       if run["started_at"] and run["completed_at"] else "Unavailable")
            return f"{case.reference} · {run['profile']} · {key}\n{outcomes}\nDuration  {elapsed}"

        def render():
            second = describe(other.currentData()) if other.count() else "No other matching acquisition."
            detail.setText(describe(first) + "\n\n" + second)

        put(dialog, other, detail, button("Close", callback=dialog.close))
        other.currentIndexChanged.connect(render)
        render()
        dialog.exec()
        dialog.deleteLater()

    def _build_audit(self):
        page, body = self._page("Audit Logs")
        self.audit_table = Grid(["Time (UTC)", "Severity", "Activity", "Case", "Details"],
                                [2, 1, 3, 1, 4], "tableAudit", records=True)
        self.audit_search, self.audit_count_label, self.audit_record_details = self._listing(
            body, self.audit_table, "Search audit events", "editAuditSearch")
        self.audit_severity = self._filter("Severity", ["All", "Info", "Warning", "Error"])
        self.audit_empty = EmptyState("audit", "No matching activity", "Clear your filters to see more events.",
                                      button("All severities", callback=lambda: self.audit_severity.setCurrentIndex(0)))
        body.layout().insertWidget(2, self.audit_empty)
        self.audit_table.itemDoubleClicked.connect(lambda _: self._inspect_event())
        self._context(self.audit_table, [button("View original event", callback=self._inspect_event),
                      button("Refresh", "btnRefreshAudit"), button("Copy event", "btnCopyAuditEvent")],
                      [self.audit_severity])
        return page

    def _build_monitor(self):
        page, body = self._page("Collection Monitor")
        self.monitor_scroll = page.findChild(QScrollArea)
        self.monitor_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        # Keep cancellation in reach even when a small display needs vertical scrolling.
        self._head.parentWidget().layout().removeWidget(self._head)
        self._head.layout().setContentsMargins(23, 17, 23, 14)
        self.page_title_widgets["Collection Monitor"].setMinimumHeight(34)
        page.layout().insertWidget(0, self._head)
        self.monitor_scroll.widget().layout().setContentsMargins(23, 0, 23, 15)
        self.monitor_empty = EmptyState("activity", "No acquisition started",
            "Plan an acquisition to follow individual artifacts.",
            button("Choose a profile", "btnMonitorGoAcquisition", "primary"))
        self.monitor_content = box(False, 0, 5)
        self.monitor_content.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Maximum)
        self.monitor_content.setMinimumHeight(220)
        monitor_layout = self.monitor_content.layout()
        run_header = QFrame()
        run_header.setObjectName("surfaceCard")
        run_header_layout = QHBoxLayout(run_header)
        run_header_layout.setContentsMargins(10, 4, 10, 4)
        run_header_layout.setSpacing(10)
        run_text = QVBoxLayout()
        run_text.setSpacing(2)
        self.monitor_status = QLabel("No active run.")
        self.monitor_status.setObjectName("sectionTitle")
        self.monitor_status.setWordWrap(True)
        self.monitor_run_meta = QLabel("Run details will appear here.")
        self.monitor_run_meta.setObjectName("secondaryText")
        self.monitor_run_meta.setWordWrap(True)
        self.monitor_run_meta.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        run_text.addWidget(self.monitor_status)
        run_text.addWidget(self.monitor_run_meta)
        self.monitor_run_badge = StatusPill("Idle", "neutral")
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
        current_layout.setContentsMargins(10, 4, 10, 4)
        current_layout.setSpacing(2)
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
        self.monitor_current_progress.setTextVisible(False)
        self.monitor_current_progress.setValue(0)
        current_header.addWidget(self.monitor_current_artifact, 1)
        current_layout.addLayout(current_header)
        current_layout.addWidget(self.monitor_current_progress)
        current_layout.addWidget(self.monitor_current_detail)
        monitor_layout.addWidget(current_panel)

        plots, self.monitor_charts = self._plots()
        self.monitor_plots = plots
        self.monitor_lower = box(False, 0, 6)
        lower = QSplitter(Qt.Horizontal)
        self.monitor_table = Grid(["Artifact", "Status", "Started (UTC)", "Duration"], [5, 2, 2, 1], "tableMonitorQueue")
        self.monitor_table.numeric = (3,)
        self.monitor_table.setMinimumHeight(108)
        self.monitor_table.setMinimumWidth(0)
        self._context(self.monitor_table, [
            button("Inspect job", callback=self._inspect_job),
            button("Collected files", callback=self._browse_monitored_run),
            button("Run history", callback=lambda: self.navigate("history")),
            button("Copy run ID", callback=lambda: QApplication.clipboard().setText(self._monitor_run_id or "")),
        ])
        self.monitor_table.itemDoubleClicked.connect(lambda _: self._inspect_job())
        self.run_timeline = ActivityTimeline("Run activity")
        self.run_timeline.setMinimumWidth(0)
        lower.setHandleWidth(6)
        lower.setChildrenCollapsible(False)
        lower.setMinimumHeight(220)
        self.monitor_table.setMinimumHeight(220)
        self.run_timeline.setMinimumHeight(220)
        lower.setFixedHeight(400)
        lower.addWidget(self.monitor_table)
        lower.addWidget(self.run_timeline)
        lower.setStretchFactor(0, 6)
        lower.setStretchFactor(1, 4)
        self.cancel_current_button = button("Cancel current artifact", "btnCancelCurrentJob", "danger")
        self.cancel_run_button = button("Cancel entire run", "btnCancelEntireRun", "danger")
        put(self._head, self.cancel_current_button, self.cancel_run_button)
        self.diagnostics_toggle = QCheckBox("Technical details")
        self.diagnostics_search = search("editDiagnosticsSearch", "Filter diagnostics")
        self.diagnostics_autoscroll = QCheckBox("Auto-scroll")
        self.diagnostics_autoscroll.setChecked(True)
        self.diagnostics = QPlainTextEdit()
        self.diagnostics.setObjectName("textDiagnostics")
        self.diagnostics.setReadOnly(True)
        self.diagnostics.setMaximumBlockCount(1000)
        self._update_monitor_diagnostics_minimum_height()
        self.diagnostics.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Expanding,
        )
        self.diagnostics.hide()
        self.monitor_filter = GraphIntervalComboBox()
        self.monitor_filter.setObjectName("comboMonitorFilter")
        self.monitor_filter.setAccessibleName("Job status")
        self.monitor_filter.setToolTip("Filter collection jobs by status")
        self.monitor_filter.setMinimumWidth(128)
        self.monitor_filter.setMinimumHeight(36)
        self.monitor_filter.view().setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.monitor_filter.addItem("All")
        self.monitor_filter.currentTextChanged.connect(self._filter_jobs)
        self.monitor_resize_handle = MonitorActivityResizeHandle(
            self._resize_monitor_activity,
            lambda: lower.height(),
        )
        self.monitor_diagnostics_toolbar = row(
            self.monitor_filter,
            self.diagnostics_toggle,
            (self.diagnostics_search, 1),
            self.diagnostics_autoscroll,
            button("Copy details", "btnCopyDiagnostics"),
        )
        put(
            self.monitor_lower,
            lower,
            self.monitor_resize_handle,
            self.monitor_diagnostics_toolbar,
            self.diagnostics,
        )
        put(body, self.monitor_empty, self.monitor_content, plots, self.monitor_lower, 1)
        self._monitor_state(False)
        return page

    def _resize_monitor_activity(self, height: int) -> None:
        self.monitor_table.parentWidget().setFixedHeight(max(300, height))
        self._refresh_monitor_page_geometry()

    def _set_monitor_diagnostics_visible(self, visible: bool) -> None:
        self.diagnostics.setVisible(visible)
        self._refresh_monitor_page_geometry()

    def _refresh_monitor_page_geometry(self) -> None:
        self.monitor_lower.updateGeometry()
        self.monitor_lower.layout().invalidate()
        self.monitor_lower.layout().activate()
        body = self.monitor_scroll.widget()
        body.layout().invalidate()
        body.layout().activate()
        body.adjustSize()
        body.updateGeometry()

    def _update_monitor_diagnostics_minimum_height(self) -> None:
        line_height = self.diagnostics.fontMetrics().lineSpacing()
        text_height = (
            line_height * 12
            + 2 * self.diagnostics.document().documentMargin()
            + 2 * self.diagnostics.frameWidth()
            + 8
        )
        self.diagnostics.setMinimumHeight(max(260, math.ceil(text_height)))

    def _monitor_state(self, has_run):
        self.monitor_empty.setVisible(not has_run)
        self.monitor_content.setVisible(has_run)
        self.monitor_lower.setVisible(has_run)
        for action in (self.cancel_current_button, self.cancel_run_button):
            action.setVisible(has_run and self._monitor_run_active)
        for key in ("running", "queued"):
            self.monitor_metrics[key].setVisible(self._monitor_run_active)
        self.monitor_content.parentWidget().layout().setSpacing(6 if has_run else 14)

    def _filter_jobs(self, state):
        for index in range(self.monitor_table.rowCount()):
            badge = self.monitor_table.cellWidget(index, 1)
            self.monitor_table.setRowHidden(index, bool(badge and state and state != "All" and badge.text() != state))

    def _inspect_job(self):
        index = self.monitor_table.currentRow()
        if index < 0:
            return
        dialog = self._dialog("Artifact details")
        badge = self.monitor_table.cellWidget(index, 1)
        values = [self.monitor_table.item(index, i).text() for i in (0, 2, 3)]
        notes = QPlainTextEdit()
        notes.setReadOnly(True)
        detail = self.monitor_table.item(index, 0).toolTip()
        notes.setPlainText(f"{detail}\n\n{badge.toolTip() or 'No warning recorded.'}")
        put(dialog, label(values[0], "section", True), label(f"{badge.text()}   /   {values[1]} UTC   /   {values[2]}"),
            notes, button("Close", callback=dialog.close))
        dialog.exec()
        dialog.deleteLater()

    def _build_settings(self):
        page, body = self._page("Settings")
        body.setMinimumWidth(0)
        self.theme_combo = self._filter("Appearance", ["Light", "Dark", "Ember Glass"])
        self.theme_combo.setObjectName("comboTheme")
        self.theme_combo.setParent(page)
        self.theme_combo.hide()
        self.settings_theme_button = button("Choose theme", "btnSettingsChooseTheme")
        self.resource_interval = GraphIntervalComboBox()
        self.resource_interval.setObjectName("comboGraphInterval")
        self.resource_interval.setAccessibleName("Graph interval")
        for seconds in (0.5, 1, 2, 5):
            self.resource_interval.addItem(f"{seconds} second" + ("" if seconds == 1 else "s"), seconds)
        self.resource_interval.setToolTip("Half a second applies to this session. Whole seconds are saved.")
        self.readiness_rows = box()
        self.readiness_rows.layout().setSpacing(10)
        self.preserve_check = QCheckBox("Preserve auto-collected prerequisites when rerunning")
        self.notifications_check = QCheckBox("Enable notifications")
        self.reduced_motion_check = QCheckBox("Reduce motion")
        self.storage_parent_label = label("", "mut", True)
        self.storage_parent_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.storage_parent_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.prerequisite_policy_button = button("Prerequisite policy", "btnSettingsPrerequisitePolicy")
        appearance = panel(
            label("Appearance", "section"),
            row(label("Theme", "mut"), 1, self.settings_theme_button),
            row(label("Graph interval", "mut"), 1, self.resource_interval),
        )
        preferences = panel(
            label("Collection preferences", "section"),
            self.preserve_check,
            self.notifications_check,
            self.reduced_motion_check,
        )
        storage = panel(
            label("Case storage", "section"),
            self.storage_parent_label,
            row(button("Choose storage parent", "btnChooseStorageParent"),
                1, self.prerequisite_policy_button),
        )
        readiness = panel(
            row(label("Readiness checks", "section"), 1, button("Check again", "btnRefreshReadiness")),
            self.readiness_rows,
        )
        put(body, appearance, preferences, storage, readiness, 1)
        return page

    def _render_readiness(self, findings):
        layout = self.readiness_rows.layout()
        while layout.count():
            old = layout.takeAt(0).widget()
            old.hide()
            old.deleteLater()
        for finding in findings:
            title = finding.title
            if title in {"Prerequisite input routing", "Validation scope"}:
                continue
            state = {"info": "Verified", "warning": "Review", "error": "Unavailable"}.get(finding.severity, "Unchecked")
            mark = QCheckBox()
            mark.setChecked(state == "Verified")
            mark.setAttribute(Qt.WA_TransparentForMouseEvents)
            mark.setFocusPolicy(Qt.NoFocus)
            mark.setAccessibleName(f"{title} {state}")
            name = label(title, "", True)
            name.setFixedWidth(172)
            description = label(finding.detail, "mut", True)
            description.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)
            description.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
            badge = label(state, "error" if state == "Unavailable" else state.lower())
            badge.setMinimumWidth(102)
            badge.setAlignment(Qt.AlignCenter)
            put(self.readiness_rows, row(mark, name, (description, 1), badge))

    def _build_help(self):
        page, body = self._page("Help")
        self.help_action_row = row(button("User guide", "btnCustosUseGuide"),
                                   button("Collector guides", "linkCollectorGuides"),
                                   button("Prerequisite policy", "linkPrerequisitePolicy"),
                                   button("About Custos", "btnAbout"), 1)
        put(body, self.help_action_row, 1)
        for title, copy in (
            ("Case management", "Press Ctrl+N to create a case. Double-click a case to inspect it. Use the top selector to switch cases before planning a run. Right-click a case to edit, close or reopen it."),
            ("Review and acquire", f"Quick selects {len(self.registry.quick_ids)} artifacts. Standard includes all {len(self.registry.standard_ids)}. For Custom, choose individual artifacts. Review the plan, collect and validate any required exports, then confirm Start Acquisition."),
            ("Inspect records", "Find definitions and required inputs in Artifact Catalogue. In Collected Artifacts, choose a case and run in the header. Select Inspect file to read supported content. Binary files show metadata only."),
            ("Monitor a run", "Follow queued and running items in Collection Monitor. Partial means some results may be missing. Right-click a run in History for actions. Double-click an audit event to inspect the original record."),
            ("Dashboard and time", "The ring summarises the latest recorded results. Graphs show live measurements over 90 seconds in Pakistan time (UTC+05:00). History and audit tables use UTC. Change the graph interval in Settings."),
            ("Permissions and storage", "Use the project launcher and approve Windows elevation. In Settings, review missing dependencies and check the destination under Collection preferences. If a drive is offline, reconnect it and refresh before continuing."),
            ("Navigation and readiness", "Press Ctrl+K to find a page, Ctrl+F to search and Ctrl+R to refresh. Right-click a table or press Shift+F10 for commands and filters. Review any flagged checks before collection."),
        ):
            put(body, panel(label(title, "section"), label(copy, "", True)))
        return page

    def _build_about(self):
        page, body = self._page("About")
        self.about_logo = label()
        self.about_logo.setFixedSize(80, 80)
        intro = put(box(False, 0, 5), row(label("Custos Forensic Suite", "title"), 1, label("Windows", "tag")),
                    label("Plan a Windows acquisition, follow its progress and trace each recorded result back to a case.", "", True))
        put(body, put(box(True, (18, 14, 22, 14), 16, "panel"), self.about_logo, (intro, 1)))
        overview = box(True, 0, 14)
        for heading, copy in (
            ("What is Custos?", "Custos is a Windows digital forensics application for examiners. It links each case to the artifacts requested, the files recorded and any gaps in collection."),
            ("How it works", "Custos builds a plan from an artifact profile and identifies required inputs. Once you confirm the plan, Custos tracks each collector and records its status, output location and audit events."),
        ):
            put(overview, (panel(label(heading, "section"), label(copy, "", True), 1), 1))
        put(body, overview, row(label("Case workflow", "section"), 1, label("Windows acquisition", "mut")))
        steps = (
            ("Organise the case", "Choose a case reference and examiner. Confirm the active case in the top bar before planning a run."),
            ("Plan the acquisition", "Choose Quick, Standard or Custom. Check the Artifact Catalogue for data sources and required inputs."),
            ("Monitor collection", "Follow the queue and elapsed time. Use the outcome chart to identify partial results that need review."),
            ("Review the evidence", "Inspect available file metadata. Compare the run with timestamped audit events to investigate warnings."),
        )
        for start in (0, 2):
            pair = box(True, 0, 14)
            for index in (start, start + 1):
                title, copy = steps[index]
                put(pair, (panel(row(label(f"{index+1:02}", "tag"), label(title, "section"), 1),
                                 label(copy, "", True), 1), 1))
            put(body, pair)
        put(body, panel(row(label("05", "tag"), label("Evidence and records", "section"), 1),
            label("File inspection is read-only. Check recorded outcomes and warnings before relying on a result.", "", True),
            label("Case metadata and audit events are saved locally. The case destination holds the collected files.", "mut", True)), 1)
        return page
