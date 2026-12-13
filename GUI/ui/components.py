from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

from PySide6.QtCharts import QChart, QChartView, QDateTimeAxis, QLineSeries, QValueAxis
from PySide6.QtCore import QPointF, QDateTime, QMargins, Qt
from PySide6.QtCore import QTimer
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QVBoxLayout,
    QWidget,
)

from GUI.ui.design_tokens import Palette, color_for
from GUI.ui.icons import svg_icon


class StatusBadge(QLabel):
    def __init__(self, text: str = "Not checked", tone: str = "neutral", parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setProperty("badgeTone", tone)
        self.setContentsMargins(8, 3, 8, 3)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setWordWrap(True)
        self.setMinimumWidth(88)
        self.setMinimumHeight(22)
        self.setMaximumWidth(220)

    def set_status(self, text: str, tone: str) -> None:
        self.setText(text)
        self.setProperty("badgeTone", tone)
        self.style().unpolish(self)
        self.style().polish(self)


class MetricCard(QFrame):
    def __init__(
        self,
        title: str,
        value: str = "—",
        detail: str = "",
        icon_name: str = "info",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("metricCard")
        self.icon_name = icon_name
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(5)
        top = QHBoxLayout()
        self.title_label = QLabel(title)
        self.title_label.setObjectName("secondaryText")
        top.addWidget(self.title_label, 1)
        self.icon_label = QLabel()
        self.icon_label.setFixedSize(20, 20)
        top.addWidget(self.icon_label)
        self.value_label = QLabel(value)
        self.value_label.setStyleSheet("font-size: 21px; font-weight: 650;")
        self.detail_label = QLabel(detail)
        self.detail_label.setObjectName("secondaryText")
        self.detail_label.setWordWrap(True)
        layout.addLayout(top)
        layout.addWidget(self.value_label)
        layout.addWidget(self.detail_label)

    def set_value(self, value: str, detail: str | None = None) -> None:
        self.value_label.setText(value)
        if detail is not None:
            self.detail_label.setText(detail)

    def set_palette(self, palette: Palette, role: str = "primary") -> None:
        self.icon_label.setPixmap(svg_icon(self.icon_name, color_for(palette, role), 18).pixmap(18, 18))


class ResourceChart(QFrame):
    def __init__(
        self,
        title: str,
        icon_name: str,
        unit: str,
        fixed_range: tuple[float, float] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("surfaceCard")
        self.icon_name = icon_name
        self.unit = unit
        self.fixed_range = fixed_range
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 8)
        layout.setSpacing(3)
        heading = QHBoxLayout()
        self.icon_label = QLabel()
        self.icon_label.setFixedSize(18, 18)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("secondaryText")
        heading.addWidget(self.icon_label)
        heading.addWidget(self.title_label, 1)
        self.value_label = QLabel("Waiting for samples")
        self.value_label.setStyleSheet("font-size: 19px; font-weight: 650;")
        layout.addLayout(heading)
        layout.addWidget(self.value_label)
        self.series = QLineSeries(self)
        chart = QChart()
        chart.addSeries(self.series)
        chart.legend().hide()
        chart.setMargins(QMargins(0, 0, 0, 0))
        chart.setBackgroundVisible(False)
        self.time_axis = QDateTimeAxis()
        self.time_axis.setFormat("HH:mm:ss")
        self.time_axis.setTickCount(4)
        self.value_axis = QValueAxis()
        self.value_axis.setLabelFormat("%.0f")
        self.value_axis.setTickCount(4)
        if fixed_range is not None:
            self.value_axis.setRange(*fixed_range)
        chart.addAxis(self.time_axis, Qt.AlignmentFlag.AlignBottom)
        chart.addAxis(self.value_axis, Qt.AlignmentFlag.AlignLeft)
        self.series.attachAxis(self.time_axis)
        self.series.attachAxis(self.value_axis)
        self.chart_view = QChartView(chart)
        self.chart_view.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.chart_view.setMinimumHeight(78)
        self.chart_view.setMaximumHeight(110)
        self.chart_view.setStyleSheet("background: transparent; border: 0;")
        layout.addWidget(self.chart_view, 1)
        self.chart = chart

    def set_samples(self, samples: Sequence[tuple[datetime, float]]) -> None:
        if not samples:
            self.value_label.setText("Waiting for samples")
            self.series.clear()
            return
        points = [
            QPointF(QDateTime.fromMSecsSinceEpoch(int(timestamp.timestamp() * 1000)).toMSecsSinceEpoch(), value)
            for timestamp, value in samples
        ]
        self.series.replace(points)
        _, latest_value = samples[-1]
        self.value_label.setText(f"{latest_value:.0f}{self.unit}")
        first = samples[0][0]
        last = samples[-1][0]
        if first == last:
            first = last - timedelta(seconds=1)
        self.time_axis.setRange(
            QDateTime.fromMSecsSinceEpoch(int(first.timestamp() * 1000)),
            QDateTime.fromMSecsSinceEpoch(int(last.timestamp() * 1000)),
        )
        if self.fixed_range is None:
            low = min(value for _, value in samples)
            high = max(value for _, value in samples)
            span = max(high - low, 1.0)
            self.value_axis.setRange(max(0.0, low - span * 0.15), high + span * 0.15)

    def set_palette(self, palette: Palette) -> None:
        role = {"cpu": "cpu", "memory": "memory", "disk": "storage"}.get(self.icon_name, "info")
        series_color = color_for(palette, role)
        self.icon_label.setPixmap(svg_icon(self.icon_name, series_color, 18).pixmap(18, 18))
        self.series.setColor(QColor(series_color))
        self.series.setPen(QPen(QColor(series_color), 2))
        self.chart.setBackgroundBrush(QColor(palette.surface))
        self.chart.setPlotAreaBackgroundBrush(QColor(palette.surface))
        self.chart.setPlotAreaBackgroundVisible(True)
        self.time_axis.setLabelsColor(QColor(palette.muted))
        self.time_axis.setLinePenColor(QColor(palette.border))
        self.time_axis.setGridLineColor(QColor(palette.grid))
        self.value_axis.setLabelsColor(QColor(palette.muted))
        self.value_axis.setLinePenColor(QColor(palette.border))
        self.value_axis.setGridLineColor(QColor(palette.grid))


class ForensicBanner(QFrame):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("forensicBanner")
        self.setMinimumHeight(142)
        self._palette: Palette | None = None

    def set_palette(self, palette: Palette) -> None:
        self._palette = palette
        self.update()

    def paintEvent(self, event: Any) -> None:
        super().paintEvent(event)
        if self._palette is None:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        color = QColor(self._palette.accent)
        color.setAlpha(32)
        pen = QPen(color, 1)
        painter.setPen(pen)
        origin_x = self.width() - 230
        for offset in range(0, 240, 24):
            painter.drawLine(origin_x + offset, 0, origin_x + offset, self.height())
        painter.setPen(QPen(color, 1.2))
        anchor = QPointF(self.width() - 45, self.height() / 2)
        for index in range(4):
            node = QPointF(self.width() - 70 - index * 36, 24 + index * 28)
            painter.drawLine(anchor, node)
            painter.drawEllipse(node, 3.2, 3.2)
        painter.setPen(QPen(color, 1))
        painter.drawEllipse(QPointF(self.width() - 70, self.height() / 2), 34, 34)
        painter.drawEllipse(QPointF(self.width() - 70, self.height() / 2), 24, 24)
        painter.end()


class EmptyState(QFrame):
    def __init__(
        self,
        icon_name: str,
        title: str,
        detail: str,
        action: QWidget | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("surfaceCard")
        self.setMinimumHeight(180)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.icon_label = QLabel()
        self.icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("sectionTitle")
        self.title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.detail_label = QLabel(detail)
        self.detail_label.setObjectName("secondaryText")
        self.detail_label.setWordWrap(True)
        self.detail_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.icon_label)
        layout.addWidget(self.title_label)
        layout.addWidget(self.detail_label)
        if action is not None:
            layout.addWidget(action, 0, Qt.AlignmentFlag.AlignCenter)
        self.icon_name = icon_name

    def set_palette(self, palette: Palette) -> None:
        self.icon_label.setPixmap(svg_icon(self.icon_name, palette.info, 28).pixmap(28, 28))


class NotificationToast(QFrame):
    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setObjectName("toast")
        self.setMaximumWidth(520)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 9, 14, 9)
        self.icon_label = QLabel()
        self.message_label = QLabel()
        self.message_label.setWordWrap(True)
        layout.addWidget(self.icon_label)
        layout.addWidget(self.message_label)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)
        self.hide()

    def show_message(
        self,
        message: str,
        icon_name: str,
        color: str,
        duration_ms: int = 3200,
    ) -> None:
        self.icon_label.setPixmap(svg_icon(icon_name, color, 18).pixmap(18, 18))
        self.message_label.setText(message)
        self.adjustSize()
        self.reposition()
        self.show()
        self.raise_()
        self._timer.start(duration_ms)

    def reposition(self) -> None:
        parent = self.parentWidget()
        if parent is not None:
            self.move(parent.width() - self.width() - 24, parent.height() - self.height() - 48)


class ActivityTimeline(QFrame):
    def __init__(self, title: str = "Recent activity", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("surfaceCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        heading = QLabel(title)
        heading.setObjectName("sectionTitle")
        self.list = QListWidget()
        self.list.setFrameShape(QFrame.Shape.NoFrame)
        self.list.setSpacing(2)
        layout.addWidget(heading)
        layout.addWidget(self.list, 1)

    def set_events(self, events: Sequence[dict[str, Any]], palette: Palette) -> None:
        self.list.clear()
        if not events:
            item = QListWidgetItem("No application activity has been recorded yet.")
            item.setFlags(Qt.ItemFlag.NoItemFlags)
            self.list.addItem(item)
            return
        for event in events:
            timestamp = str(event.get("timestamp", ""))
            try:
                dt = datetime.fromisoformat(timestamp)
                local_time = dt.astimezone().strftime("%b %d · %H:%M:%S %Z")
            except ValueError:
                local_time = timestamp
            severity = str(event.get("severity", "info"))
            action = str(event.get("action", "Activity"))
            detail = str(event.get("detail", ""))
            item = QListWidgetItem(f"{local_time}   {action.replace('.', ' ').title()}\n{detail}")
            action_key = action.casefold()
            icon_name = (
                "folder" if "case" in action_key else
                "shield_check" if "readiness" in action_key else
                "check" if "completed" in action_key or "successful" in action_key else
                "stop" if "cancelled" in action_key else
                "shield" if "failed" in action_key else
                "activity"
            )
            if severity == "error" or "failed" in action_key:
                role = "error"
            elif severity == "warning" or "cancelled" in action_key:
                role = "warning"
            elif severity == "success" or any(
                marker in action_key for marker in ("completed", "successful", "readiness")
            ):
                role = "success"
            else:
                role = "info"
            color = color_for(palette, role)
            item.setIcon(svg_icon(icon_name, color, 16))
            item.setToolTip(timestamp)
            self.list.addItem(item)
