from __future__ import annotations

import math
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from typing import Any

from PySide6.QtCharts import QLineSeries
from PySide6.QtCore import QPointF, QRect, QRectF, QSize, Qt
from PySide6.QtCore import QTimer
from PySide6.QtGui import QColor, QFont, QFontMetricsF, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QSizePolicy,
    QStyledItemDelegate,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from GUI.ui.design_tokens import LIGHT, Palette, color_for
from GUI.ui.icons import svg_icon
from GUI.ui.studio_widgets import Grid, box, label, put, row


PAKISTAN_TIME = timezone(timedelta(hours=5))


def _graph_timestamp(value: datetime) -> str:
    pkt = value.astimezone(PAKISTAN_TIME)
    meridiem = "AM" if pkt.hour < 12 else "PM"
    return f"{pkt.strftime('%I:%M:%S')} {meridiem}"


BADGE_COLORS = {
    "ready": ("#087457", "#e1f6ed", "#5ce1bd", "#143835"),
    "success": ("#087457", "#e1f6ed", "#5ce1bd", "#143835"),
    "warning": ("#995109", "#fff1d9", "#ffd183", "#49371f"),
    "info": ("#235acb", "#e5efff", "#a9caff", "#1d3457"),
    "error": ("#bb3844", "#ffe7ea", "#ffadad", "#462831"),
    "neutral": ("#506078", "#ecf0f5", "#bcc9db", "#29364a"),
}


class StatusDelegate(QStyledItemDelegate):
    """Render visible records without allocating one QWidget per evidence file."""

    def initStyleOption(self, option, index):
        super().initStyleOption(option, index)
        option.text = ""

    def paint(self, painter, option, index):
        super().paint(painter, option, index)
        caption = index.data() or ""
        colors = BADGE_COLORS.get(index.data(Qt.UserRole + 1), BADGE_COLORS["neutral"])
        night = self.parent().window()._palette is not LIGHT
        fg, bg = colors[2:] if night else colors[:2]
        rect = option.rect.adjusted(11, 0, -3, 0)
        rect.setWidth(min(rect.width(), option.fontMetrics.horizontalAdvance(caption) + 18))
        if self.parent().centered:
            rect.moveCenter(option.rect.center())
        rect.setTop(option.rect.center().y() - 11)
        rect.setHeight(23)
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(bg))
        painter.drawRoundedRect(rect, 11, 11)
        painter.setPen(QColor(fg))
        painter.drawText(rect, Qt.AlignCenter, option.fontMetrics.elidedText(caption, Qt.ElideRight, rect.width()))
        painter.restore()


class StatusBadge(QLabel):
    """Draw a text-sized pill even when Qt assigns the entire table cell."""

    def __init__(self, text="Not checked", tone="neutral", parent=None):
        super().__init__(text, parent)
        self.setTextFormat(Qt.PlainText)
        self.setProperty("badgeTone", tone)
        self.setWordWrap(True)
        self.setMinimumHeight(23)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)

    def set_status(self, text, tone):
        self.setProperty("badgeTone", tone)
        self.setText(text)
        self.update()
        self.updateGeometry()

    def sizeHint(self):
        metrics = QFontMetricsF(self.font())
        return QSize(
            round(metrics.horizontalAdvance(self.text()) + 28),
            max(23, round(metrics.height() + 6)),
        )

    def minimumSizeHint(self):
        return self.sizeHint()

    def paintEvent(self, event):
        tone = self.property("badgeTone")
        night = getattr(self.window(), "_palette", LIGHT) is not LIGHT
        tones = BADGE_COLORS
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        rect = self.rect()
        rect.setHeight(23)
        rect.setWidth(min(self.width(), self.fontMetrics().horizontalAdvance(self.text()) + 18))
        rect.moveCenter(self.rect().center())
        table = self.parentWidget().parentWidget() if self.parentWidget() else None
        if isinstance(table, Grid) and not table.centered:
            rect.moveLeft(min(11, self.width() - rect.width()))
        if tone != "plain":
            colors = tones.get(tone, tones["neutral"])
            fg, bg = colors[2:] if night else colors[:2]
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(bg))
            painter.drawRoundedRect(rect, 11, 11)
            painter.setPen(QColor(fg))
        else:
            painter.setPen(self.palette().windowText().color())
        painter.drawText(rect, Qt.AlignCenter, self.text())
        painter.end()


class StatusPill(StatusBadge):
    """A comfortably padded status badge for non-table summaries."""

    HORIZONTAL_PADDING = 14
    VERTICAL_PADDING = 6
    MINIMUM_HEIGHT = 32

    def __init__(self, text="Not checked", tone="neutral", parent=None):
        super().__init__(text, tone, parent)
        self.setWordWrap(False)
        self.setMinimumHeight(self.MINIMUM_HEIGHT)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        font = QFont(self.font())
        font.setWeight(QFont.Weight.DemiBold)
        self.setFont(font)
        if tone == "plain":
            self.setProperty("badgeTone", "neutral")
        self.updateGeometry()

    def set_status(self, text, tone):
        super().set_status(text, "neutral" if tone == "plain" else tone)
        self.setWordWrap(False)
        self.updateGeometry()

    def _badge_font(self) -> QFont:
        font = QFont(self.font())
        font.setWeight(QFont.Weight.DemiBold)
        return font

    def sizeHint(self):
        metrics = QFontMetricsF(self._badge_font())
        return QSize(
            round(metrics.horizontalAdvance(self.text()) + 2 * self.HORIZONTAL_PADDING),
            max(self.MINIMUM_HEIGHT, round(metrics.height() + 2 * self.VERTICAL_PADDING)),
        )

    def minimumSizeHint(self):
        return self.sizeHint()

    def paintEvent(self, event):
        tone = self.property("badgeTone")
        night = getattr(self.window(), "_palette", LIGHT) is not LIGHT
        fg, bg = BADGE_COLORS.get(tone, BADGE_COLORS["neutral"])[2 if night else 0:4 if night else 2]
        rect = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        border = QColor(fg)
        border.setAlpha(70)
        painter.setPen(QPen(border, 1))
        painter.setBrush(QColor(bg))
        painter.drawRoundedRect(rect, rect.height() / 2, rect.height() / 2)
        text_rect = rect.adjusted(self.HORIZONTAL_PADDING, 0, -self.HORIZONTAL_PADDING, 0)
        painter.setPen(QColor(fg))
        painter.setFont(self._badge_font())
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignCenter, self.text())
        painter.end()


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


class RecordDetailsPanel(QFrame):
    """Six persistent, selectable fields shared by the four record pages."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("panel")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(7)
        layout.addWidget(label("Record details", "section"))
        grid = QGridLayout()
        grid.setSpacing(9)
        self.fields = []
        for index in range(6):
            title, mark, value = label("", "mut"), label(), label("", "metric", True)
            value.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)
            line = row(value)
            tile = put(box(False, (12, 9, 12, 10), 4, "field"), row(title, 1, mark), line)
            r, c = divmod(index, 3)
            grid.setRowMinimumHeight(r, 72)
            grid.setRowStretch(r, 1)
            grid.setColumnStretch(c, 1)
            grid.addWidget(tile, r, c)
            self.fields.append((title, mark, value))
        layout.addLayout(grid)
        self._palette = LIGHT
        self.hide()

    def set_record(self, fields):
        self.setVisible(bool(fields))
        if not fields:
            return
        for (title, mark, value), (key, text, icon, tone, _) in zip(self.fields, fields, strict=True):
            title.setText(key)
            mark.setProperty("iconName", icon)
            value.setText(str(text))
            value.setToolTip(str(text))
            value.setAccessibleName(key)
            kind = {"ready": "verified", "warning": "review", "error": "error",
                    "neutral": "unchecked", "info": "tag"}.get(tone, "metric")
            value.setObjectName(kind)
            value.setSizePolicy(QSizePolicy.Maximum if tone else QSizePolicy.Ignored, QSizePolicy.Preferred)
            value.setWordWrap(not tone)
            value.parentWidget().layout().setAlignment(value, Qt.AlignLeft if tone else Qt.AlignmentFlag(0))
            value.style().unpolish(value)
            value.style().polish(value)
            # A reused QLabel can keep the size hint from its previous style.
            # Reserve the Studio badge inset even on the first row selection.
            if tone:
                metrics = value.fontMetrics()
                value.setMinimumSize(metrics.horizontalAdvance(value.text()) + 26, metrics.height() + 8)
                value.setAlignment(Qt.AlignCenter)
            else:
                value.setMinimumSize(0, 0)
                value.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            value.updateGeometry()
        self.set_palette(getattr(self.window(), "_palette", self._palette))

    def set_palette(self, palette):
        self._palette = palette
        for _, mark, _ in self.fields:
            mark.setPixmap(svg_icon(mark.property("iconName") or "info", palette.navigation_text, 18).pixmap(18, 18))


class ProfileCard(QPushButton):
    """V3.7 acquisition profile tile with separate title and detail text."""

    def __init__(
        self,
        name: str,
        count: str,
        description: str,
        icon_name: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.name = name
        self.detail = f"{count} · {description}"
        self.icon_name = icon_name
        self.setObjectName(f"profileCard{name}")
        self.setProperty("buttonRole", "profileCard")
        self.setAccessibleName(name)
        self.setAccessibleDescription(self.detail)
        self.setToolTip(description)
        self.setFixedHeight(94)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.setCheckable(True)
        self.setAutoDefault(False)

    def paintEvent(self, event: Any) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        palette = getattr(self.window(), "_palette", LIGHT)
        tint = palette.accent if self.isChecked() else palette.muted
        icon = svg_icon(self.icon_name, tint, 16).pixmap(16, 16)
        painter.drawPixmap(11, 39, icon)

        font = self.font()
        font.setPixelSize(13)
        painter.setFont(font)
        painter.setPen(self.palette().buttonText().color())
        text_rect = QRect(31, 0, max(1, self.width() - 40), 74)
        flags = Qt.AlignmentFlag.AlignLeft | Qt.TextFlag.TextWordWrap
        detail_height = painter.boundingRect(text_rect, flags, self.detail).height()
        title_y = int((94 - 21 - detail_height) / 2)
        title_font = QFont(font)
        title_font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(title_font)
        painter.drawText(
            QRect(31, title_y, text_rect.width(), 20),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            self.name,
        )
        painter.setFont(font)
        painter.drawText(
            QRect(31, title_y + 21, text_rect.width(), detail_height + 2),
            flags,
            self.detail,
        )
        painter.end()


class ResourcePlotCanvas(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.samples: tuple[tuple[datetime, float], ...] = ()
        self.unit = "%"
        self.fixed_range: tuple[float, float] | None = None
        self._palette = LIGHT
        self._series_color = LIGHT.cpu
        self.setMinimumHeight(84)
        self.setMouseTracking(True)

    def timestamps(self):
        end = self.samples[-1][0] if self.samples else datetime.now(timezone.utc)
        return [(end - timedelta(seconds=offset)).astimezone(PAKISTAN_TIME)
                for offset in (90, 60, 30, 0)]

    def mouseMoveEvent(self, event):
        if not self.samples:
            return
        fraction = (event.position().x() - 37) / max(1, self.width() - 46)
        target = self.samples[-1][0] - timedelta(seconds=90 * (1 - fraction))
        timestamp, value = min(self.samples, key=lambda sample: abs((sample[0] - target).total_seconds()))
        if abs((timestamp - target).total_seconds()) <= 3:
            pkt = timestamp.astimezone(PAKISTAN_TIME)
            QToolTip.showText(event.globalPosition().toPoint(), f"{_graph_timestamp(pkt)} PKT · {value:.1f}{self.unit}", self)
        else:
            QToolTip.hideText()

    def paintEvent(self, event: Any) -> None:
        del event
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setFont(QFont("Segoe UI", 8))
        muted = QColor(self._palette.muted)
        line_color = QColor(self._series_color)
        width = self.width()
        height = self.height()
        left = 37
        right = max(left + 1, width - 9)
        top = 11
        bottom = max(top + 1, height - 21)
        samples = self.samples
        if self.fixed_range is not None:
            low, high = self.fixed_range
        elif samples:
            values = [value for _, value in samples]
            data_low, data_high = min(values), max(values)
            span = max(data_high - data_low, 8.0)
            low = max(0.0, round((data_high + data_low - span) / 2))
            high = max(data_high, low + span)
        else:
            low, high = (0.0, 1.0)

        for index in range(3):
            ratio = index / 2
            y = top + (bottom - top) * ratio
            value = high - (high - low) * ratio
            painter.setPen(QPen(QColor(self._palette.grid), 1))
            painter.drawLine(QPointF(left, y), QPointF(right, y))
            painter.setPen(muted)
            if self.unit == "%":
                text = f"{value:.0f}%"
            elif (high - low) / 2 < 1:
                text = f"{value:.1f}"
            else:
                text = f"{value:.0f}"
            painter.drawText(
                QRectF(0, y - 8, left - 5, 16),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                text,
            )

        if samples:
            last = samples[-1][0]
            path = QPainterPath()
            for index, (stamp, value) in enumerate(samples):
                position = ((stamp - last).total_seconds() + 90) / 90
                x = left + (right - left) * max(0.0, min(1.0, position))
                y = bottom - ((value - low) / max(high - low, 0.001)) * (bottom - top)
                point = QPointF(x, y)
                if index == 0:
                    path.moveTo(point)
                else:
                    path.lineTo(point)
            painter.save()
            painter.setClipRect(QRectF(left, top, right - left, bottom - top))
            painter.setPen(QPen(line_color, 2))
            painter.drawPath(path)
            area = QPainterPath(path)
            area.lineTo(right, bottom)
            area.lineTo(path.elementAt(0).x, bottom)
            area.closeSubpath()
            gradient = QLinearGradient(0, top, 0, bottom)
            fill = QColor(line_color)
            fill.setAlpha(58)
            gradient.setColorAt(0, fill)
            fill.setAlpha(3)
            gradient.setColorAt(1, fill)
            painter.fillPath(area, gradient)
            painter.restore()
        else:
            painter.setPen(muted)
            painter.drawText(
                QRectF(left, top, right - left, bottom - top),
                Qt.AlignmentFlag.AlignCenter,
                "Waiting for samples",
            )

        labels = [_graph_timestamp(stamp) for stamp in self.timestamps()]
        max_label_width = max(1.0, (width - 18) / 4)
        font = QFont("Segoe UI")
        for pixel_size in (9, 8, 7, 6, 5):
            font.setPixelSize(pixel_size)
            if max(QFontMetricsF(font).horizontalAdvance(text) for text in labels) <= max_label_width:
                break
        painter.setFont(font)
        painter.setPen(muted)
        label_width = max(QFontMetricsF(font).horizontalAdvance(text) for text in labels) + 2
        x_start = max(left, label_width / 2 + 2)
        x_end = min(right, width - label_width / 2 - 2)
        for index, text in enumerate(labels):
            x = x_start + (x_end - x_start) * index / 3
            painter.drawText(
                QRectF(x - label_width / 2, height - 18, label_width, 18),
                Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter,
                text,
            )
        painter.end()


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
        self.setObjectName("panel")
        self.icon_name = icon_name
        self.unit = unit
        self.fixed_range = fixed_range
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(4)
        self.title_label = label(title, "mut")
        self.value_label = label("Waiting", "metric")
        self.value_label.setMinimumWidth(85 if "GiB" in unit else 46)
        self.value_label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        layout.addWidget(row(self.title_label, 1, self.value_label))
        self.series = QLineSeries(self)
        self.plot_canvas = ResourcePlotCanvas(self)
        self.plot_canvas.setMaximumHeight(84)
        self.plot_canvas.unit = unit
        self.plot_canvas.fixed_range = fixed_range
        self.chart_view = self.plot_canvas
        layout.addWidget(self.plot_canvas)


    def set_samples(self, samples: Sequence[tuple[datetime, float]]) -> None:
        if samples:
            cutoff = samples[-1][0] - timedelta(seconds=90)
            samples = [item for item in samples if item[0] >= cutoff]
        self.plot_canvas.samples = tuple(samples)
        if not samples:
            self.value_label.setText("Waiting")
            self.series.clear()
            self.plot_canvas.update()
            return
        points = [
            QPointF(timestamp.timestamp() * 1000, value)
            for timestamp, value in samples
        ]
        self.series.replace(points)
        _, latest_value = samples[-1]
        self.value_label.setText(f"{latest_value:.0f}%" if self.unit == "%" else f"{latest_value:.1f} GiB")
        self.plot_canvas.update()

    def set_palette(self, palette: Palette) -> None:
        role = {"cpu": "cpu", "memory": "memory", "disk": "storage"}.get(self.icon_name, "info")
        series_color = color_for(palette, role)

        self.series.setColor(QColor(series_color))
        self.series.setPen(QPen(QColor(series_color), 2))
        self.value_label.setStyleSheet(f"color: {series_color};")
        self.plot_canvas._palette = palette
        self.plot_canvas._series_color = series_color
        self.plot_canvas.update()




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
        self.setObjectName("panel")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)
        self.title_label = label(title, "section")
        self.detail_label = label(detail, "mut", True)
        layout.addWidget(self.title_label)
        layout.addWidget(self.detail_label)
        if action is not None:
            layout.addWidget(row(action, 1))
        self.icon_name = icon_name

    def set_palette(self, palette: Palette) -> None:
        self.detail_label.setStyleSheet(f"color:{palette.muted}")


class NotificationToast(QFrame):
    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setObjectName("notificationToast")
        self.setMaximumWidth(520)
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setAutoFillBackground(True)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(10)
        self.icon_label = QLabel()
        self.icon_label.setFixedSize(20, 20)
        text_column = QVBoxLayout()
        text_column.setContentsMargins(0, 0, 0, 0)
        text_column.setSpacing(2)
        self.title_label = QLabel()
        self.title_label.setObjectName("notificationTitle")
        self.title_label.setWordWrap(True)
        self.title_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.message_label = QLabel()
        self.message_label.setWordWrap(True)
        self.message_label.setObjectName("notificationMessage")
        self.message_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        text_column.addWidget(self.title_label)
        text_column.addWidget(self.message_label)
        layout.addWidget(self.icon_label)
        layout.addLayout(text_column, 1)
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
        title: str | None = None,
    ) -> None:
        self.icon_label.setPixmap(svg_icon(icon_name, color, 18).pixmap(18, 18))
        self.title_label.setText(title or "Notification")
        self.message_label.setText(message)
        palette = getattr(self.parentWidget(), "_palette", LIGHT)
        surface = getattr(palette, "surface", "#202b3a")
        edge = getattr(palette, "edge", "#40516a")
        title_color = getattr(palette, "text", "#eaf0f8")
        message_color = getattr(palette, "muted", "#aeb9c8")
        self.setStyleSheet(
            "QFrame#notificationToast {"
            f"background-color:{surface}; border:1px solid {edge}; border-radius:12px;"
            "}"
            "QLabel#notificationTitle {"
            f"color:{title_color}; font-size:14px; font-weight:700;"
            "}"
            "QLabel#notificationMessage {"
            f"color:{message_color}; font-size:12px;"
            "}"
        )
        self.adjustSize()
        self.reposition()
        self.show()
        self.raise_()
        self._timer.start(duration_ms)

    def reposition(self) -> None:
        parent = self.parentWidget()
        if parent is not None:
            margin = 24
            x = max(margin, parent.width() - self.width() - margin)
            y = max(margin, parent.height() - self.height() - margin)
            self.move(x, y)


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
        self.list.setWordWrap(True)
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
            text_width = max(
                self.list.fontMetrics().horizontalAdvance(str(local_time)),
                self.list.fontMetrics().horizontalAdvance(str(detail)),
            )
            estimated_lines = max(1, math.ceil(text_width / max(180, self.list.viewport().width() - 44)))
            item.setSizeHint(QSize(0, max(58, 28 + estimated_lines * 18)))
            self.list.addItem(item)
