from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication


@dataclass(frozen=True)
class Palette:
    background: str
    content_background: str
    sidebar: str
    surface: str
    raised: str
    input_background: str
    disabled_background: str
    disabled_text: str
    text: str
    secondary: str
    muted: str
    accent: str
    accent_secondary: str
    accent_hover: str
    accent_pressed: str
    primary_button_text: str
    error_button_text: str
    navigation_selected: str
    navigation_hover: str
    navigation_text: str
    focus: str
    cpu: str
    memory: str
    storage: str
    chart_extra: str
    info: str
    purple: str
    amber: str
    success: str
    warning: str
    error: str
    info_surface: str
    purple_surface: str
    amber_surface: str
    success_surface: str
    warning_surface: str
    error_surface: str
    info_border: str
    success_border: str
    warning_border: str
    error_border: str
    selection_background: str
    selection_text: str
    border: str
    grid: str


DARK = Palette(
    background="#0B1220",
    content_background="#0B1220",
    sidebar="#101A2B",
    surface="#162338",
    raised="#1D2E45",
    input_background="#162338",
    disabled_background="#162338",
    disabled_text="#8293A8",
    text="#EDF3FC",
    secondary="#ADBCD0",
    muted="#8293A8",
    accent="#2DD4BF",
    accent_secondary="#60A5FA",
    accent_hover="#5EEAD4",
    accent_pressed="#101A2B",
    primary_button_text="#071B22",
    error_button_text="#3F0715",
    navigation_selected="#173B43",
    navigation_hover="#1D2E45",
    navigation_text="#2DD4BF",
    focus="#2DD4BF",
    cpu="#60A5FA",
    memory="#A78BFA",
    storage="#FBBF24",
    chart_extra="#ADBCD0",
    info="#60A5FA",
    purple="#A78BFA",
    amber="#FBBF24",
    success="#4ADE80",
    warning="#FBBF24",
    error="#FB7185",
    info_surface="#1C3048",
    purple_surface="#2B2746",
    amber_surface="#3A301D",
    success_surface="#1D382D",
    warning_surface="#3A301D",
    error_surface="#3C2532",
    info_border="#365C85",
    success_border="#35754D",
    warning_border="#806629",
    error_border="#864255",
    selection_background="#173B43",
    selection_text="#EDF3FC",
    border="#30435E",
    grid="#30435E",
)

LIGHT = Palette(
    background="#F1F5FA",
    content_background="#F1F5FA",
    sidebar="#FFFFFF",
    surface="#FFFFFF",
    raised="#E8EFF7",
    input_background="#FFFFFF",
    disabled_background="#FFFFFF",
    disabled_text="#68788D",
    text="#17243A",
    secondary="#52647A",
    muted="#68788D",
    accent="#0F766E",
    accent_secondary="#1D4ED8",
    accent_hover="#115E59",
    accent_pressed="#FFFFFF",
    primary_button_text="#FFFFFF",
    error_button_text="#FFFFFF",
    navigation_selected="#D8F0EC",
    navigation_hover="#E8EFF7",
    navigation_text="#0F766E",
    focus="#0F766E",
    cpu="#1D4ED8",
    memory="#6D28D9",
    storage="#92400E",
    chart_extra="#52647A",
    info="#1D4ED8",
    purple="#6D28D9",
    amber="#92400E",
    success="#166534",
    warning="#92400E",
    error="#BE123C",
    info_surface="#DBEAFE",
    purple_surface="#EDE9FE",
    amber_surface="#FEF3C7",
    success_surface="#DCFCE7",
    warning_surface="#FEF3C7",
    error_surface="#FFE4E6",
    info_border="#93C5FD",
    success_border="#86EFAC",
    warning_border="#FCD34D",
    error_border="#FDA4AF",
    selection_background="#D8F0EC",
    selection_text="#17243A",
    border="#CBD5E1",
    grid="#DCE4EF",
)

GRAPHITE = Palette(
    background="#292825",
    content_background="#34332F",
    sidebar="#302F2C",
    surface="#403F3B",
    raised="#494843",
    input_background="#373632",
    disabled_background="#383733",
    disabled_text="#AAA59B",
    text="#F4F2ED",
    secondary="#C9C5BC",
    muted="#A6A197",
    accent="#F4774F",
    accent_secondary="#AFC3D4",
    accent_hover="#FF8963",
    accent_pressed="#DE623C",
    primary_button_text="#211B17",
    error_button_text="#211B17",
    navigation_selected="#594137",
    navigation_hover="#48443E",
    navigation_text="#FFAE8E",
    focus="#FFB547",
    cpu="#FFB547",
    memory="#64CD70",
    storage="#F4774F",
    chart_extra="#C9C5BC",
    info="#AFC3D4",
    purple="#C9C5BC",
    amber="#FFB547",
    success="#64CD70",
    warning="#FFB547",
    error="#F08080",
    info_surface="#3D464B",
    purple_surface="#494843",
    amber_surface="#4A412F",
    success_surface="#344538",
    warning_surface="#4A412F",
    error_surface="#493A37",
    info_border="#65757D",
    success_border="#527956",
    warning_border="#8A7042",
    error_border="#A86158",
    selection_background="#594137",
    selection_text="#FFAE8E",
    border="#5B5952",
    grid="#5B5952",
)

SPACING = {
    "xs": 4,
    "sm": 8,
    "md": 12,
    "lg": 16,
    "xl": 24,
    "xxl": 32,
}

RADIUS = {"sm": 6, "md": 9, "lg": 12}
CONTROL_HEIGHT = 38
NAV_ROW_HEIGHT = 42
SAMPLE_INTERVAL_MS = 1000
SAMPLE_HISTORY = 90
MOTION_FAST_MS = 120
MOTION_PAGE_MS = 180


def _qt_palette(palette: Palette) -> QPalette:
    qt_palette = QPalette()
    common_roles = {
        QPalette.ColorRole.Window: palette.background,
        QPalette.ColorRole.WindowText: palette.text,
        QPalette.ColorRole.Base: palette.input_background,
        QPalette.ColorRole.AlternateBase: palette.raised,
        QPalette.ColorRole.ToolTipBase: palette.raised,
        QPalette.ColorRole.ToolTipText: palette.text,
        QPalette.ColorRole.Text: palette.text,
        QPalette.ColorRole.Button: palette.raised,
        QPalette.ColorRole.ButtonText: palette.text,
        QPalette.ColorRole.BrightText: palette.error,
        QPalette.ColorRole.Light: palette.raised,
        QPalette.ColorRole.Midlight: palette.surface,
        QPalette.ColorRole.Dark: palette.border,
        QPalette.ColorRole.Mid: palette.border,
        QPalette.ColorRole.Shadow: palette.background,
        QPalette.ColorRole.Highlight: palette.accent,
        QPalette.ColorRole.HighlightedText: palette.primary_button_text,
        QPalette.ColorRole.Link: palette.accent,
        QPalette.ColorRole.LinkVisited: palette.accent_secondary,
        QPalette.ColorRole.PlaceholderText: palette.muted,
    }
    for group in (QPalette.ColorGroup.Active, QPalette.ColorGroup.Inactive):
        for role, color in common_roles.items():
            qt_palette.setColor(group, role, QColor(color))

    disabled_roles = {
        QPalette.ColorRole.Window: palette.background,
        QPalette.ColorRole.WindowText: palette.disabled_text,
        QPalette.ColorRole.Base: palette.disabled_background,
        QPalette.ColorRole.AlternateBase: palette.raised,
        QPalette.ColorRole.ToolTipBase: palette.raised,
        QPalette.ColorRole.ToolTipText: palette.disabled_text,
        QPalette.ColorRole.Text: palette.disabled_text,
        QPalette.ColorRole.Button: palette.disabled_background,
        QPalette.ColorRole.ButtonText: palette.disabled_text,
        QPalette.ColorRole.BrightText: palette.error,
        QPalette.ColorRole.Highlight: palette.border,
        QPalette.ColorRole.HighlightedText: palette.disabled_text,
        QPalette.ColorRole.PlaceholderText: palette.disabled_text,
    }
    for role, color in disabled_roles.items():
        qt_palette.setColor(QPalette.ColorGroup.Disabled, role, QColor(color))
    return qt_palette


def color_for(palette: Palette, role: str) -> str:
    return {
        "primary": palette.accent,
        "info": palette.info,
        "cpu": palette.cpu,
        "memory": palette.memory,
        "purple": palette.purple,
        "storage": palette.storage,
        "amber": palette.amber,
        "chart_extra": palette.chart_extra,
        "success": palette.success,
        "warning": palette.warning,
        "error": palette.error,
        "muted": palette.muted,
    }.get(role, palette.secondary)


def stylesheet(theme: str) -> str:
    palette = {
        "dark": DARK,
        "light": LIGHT,
        "graphite": GRAPHITE,
    }.get(theme, DARK)
    disabled_button_background = palette.disabled_background if theme == "graphite" else palette.surface
    disabled_primary_background = palette.disabled_background if theme == "graphite" else palette.raised
    button_focus_rule = (
        f"""        QPushButton:focus {{
            border-color: {palette.focus};
        }}
"""
        if theme == "graphite"
        else ""
    )
    return f"""
        QWidget {{
            color: {palette.text};
            font-family: "Segoe UI";
            font-size: 13px;
        }}
        QMainWindow, QDialog, QWidget#appCanvas {{
            background: {palette.background};
        }}
        QStackedWidget, QScrollArea, QAbstractScrollArea, QWidget#contentPanel {{
            background: {palette.content_background};
        }}
        QStackedWidget > QWidget {{
            background: {palette.content_background};
        }}
        QFrame#sidebar QScrollArea, QFrame#sidebar QAbstractScrollArea,
        QFrame#sidebar QScrollArea QWidget#qt_scrollarea_viewport,
        QFrame#sidebar QAbstractScrollArea QWidget#qt_scrollarea_viewport {{
            background: {palette.sidebar};
        }}
        QScrollArea QWidget#qt_scrollarea_viewport,
        QAbstractScrollArea QWidget#qt_scrollarea_viewport {{
            background: {palette.content_background};
        }}
        QAbstractItemView QWidget#qt_scrollarea_viewport {{
            background: {palette.surface};
        }}
        QPlainTextEdit QWidget#qt_scrollarea_viewport {{
            background: {palette.input_background};
        }}
        QPlainTextEdit:disabled QWidget#qt_scrollarea_viewport {{
            background: {palette.disabled_background};
        }}
        QFrame#sidebar {{
            background: {palette.sidebar};
            border-right: 1px solid {palette.border};
        }}
        QLabel#brandTitle {{
            color: {palette.text};
            font-size: 15px;
            font-weight: 700;
        }}
        QLabel#brandSubtitle, QLabel#secondaryText {{
            color: {palette.secondary};
        }}
        QLabel#pageTitle {{
            color: {palette.text};
            font-size: 24px;
            font-weight: 650;
        }}
        QLabel#pageDescription {{
            color: {palette.secondary};
            font-size: 13px;
        }}
        QLabel#sectionTitle {{
            color: {palette.text};
            font-size: 15px;
            font-weight: 650;
        }}
        QLabel#eyebrow {{
            color: {palette.accent};
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 1px;
        }}
        QFrame#sidebar QLabel#eyebrow {{
            color: {palette.muted};
            background: transparent;
        }}
        QFrame#surfaceCard, QFrame#metricCard, QFrame#profileCard, QFrame#detailPanel {{
            background: {palette.surface};
            border: 1px solid {palette.border};
            border-radius: 10px;
        }}
        QFrame#metricCard[highlight="true"] {{
            border-left: 3px solid {palette.accent};
        }}
        QFrame#profileCard[checked="true"] {{
            background: {palette.raised};
            border: 1px solid {palette.accent};
        }}
        QFrame#forensicBanner {{
            background: {palette.surface};
            border: 1px solid {palette.border};
            border-radius: 12px;
        }}
        QPushButton {{
            background: {palette.raised};
            color: {palette.text};
            border: 1px solid {palette.border};
            border-radius: 8px;
            padding: 8px 12px;
            min-height: 20px;
        }}
        QPushButton:hover {{
            background: {palette.surface};
            border-color: {palette.accent_secondary};
        }}
        QPushButton:pressed {{
            background: {palette.accent_pressed};
        }}
{button_focus_rule}
        QPushButton:disabled {{
            background: {disabled_button_background};
            color: {palette.disabled_text};
            border-color: {palette.border};
        }}
        QPushButton[buttonRole="primary"] {{
            background: {palette.accent};
            color: {palette.primary_button_text};
            border-color: {palette.accent};
            font-weight: 650;
        }}
        QPushButton[buttonRole="primary"]:hover {{
            background: {palette.accent_hover};
            color: {palette.primary_button_text};
        }}
        QPushButton[buttonRole="primary"]:pressed {{
            background: {palette.accent_pressed};
            border-color: {palette.accent_pressed};
        }}
        QPushButton[buttonRole="primary"]:disabled {{
            background: {disabled_primary_background};
            color: {palette.disabled_text};
            border-color: {palette.border};
        }}
        QPushButton[buttonRole="danger"] {{
            background: {palette.error};
            color: {palette.error_button_text};
            border-color: {palette.error};
        }}
        QPushButton[buttonRole="danger"]:disabled {{
            background: {disabled_primary_background};
            color: {palette.disabled_text};
            border-color: {palette.border};
        }}
        QPushButton[buttonRole="ghost"] {{
            background: transparent;
            border-color: transparent;
        }}
        QPushButton[navPage] {{
            background: transparent;
            border: 0;
            border-radius: 8px;
            text-align: left;
            padding: 8px 12px;
            min-height: 24px;
        }}
        QPushButton[navPage]:hover {{
            background: {palette.navigation_hover};
        }}
        QPushButton[navPage]:checked {{
            color: {palette.navigation_text};
            background: {palette.navigation_selected};
            border-left: 3px solid {palette.accent};
            font-weight: 650;
        }}
        QPushButton#futureNav {{
            background: transparent;
            border: 0;
            color: {palette.muted};
            text-align: left;
            padding: 7px 12px;
            min-height: 22px;
        }}
        QPushButton[buttonRole="profile"] {{
            text-align: left;
            padding: 10px;
            min-height: 72px;
        }}
        QPushButton[buttonRole="profile"]:checked {{
            border: 1px solid {palette.accent};
            background: {palette.raised};
        }}
        QLineEdit, QComboBox, QSpinBox, QPlainTextEdit {{
            background: {palette.input_background};
            color: {palette.text};
            border: 1px solid {palette.border};
            border-radius: 7px;
            padding: 7px;
            selection-background-color: {palette.selection_background};
            selection-color: {palette.selection_text};
        }}
        QTableWidget, QListWidget {{
            background: {palette.surface};
            color: {palette.text};
            border: 1px solid {palette.border};
            border-radius: 7px;
            padding: 7px;
            selection-background-color: {palette.selection_background};
            selection-color: {palette.selection_text};
        }}
        QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled,
        QPlainTextEdit:disabled, QTableWidget:disabled, QListWidget:disabled {{
            background: {palette.disabled_background};
            color: {palette.disabled_text};
            border-color: {palette.border};
        }}
        QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus,
        QTableWidget:focus, QListWidget:focus {{
            border-color: {palette.focus};
        }}
        QComboBox QAbstractItemView, QAbstractItemView {{
            background: {palette.surface};
            color: {palette.text};
            border: 1px solid {palette.border};
            selection-background-color: {palette.navigation_selected};
            selection-color: {palette.text};
        }}
        QAbstractItemView::item:selected {{
            background: {palette.navigation_selected};
            color: {palette.text};
        }}
        QCheckBox:disabled, QRadioButton:disabled {{
            color: {palette.disabled_text};
        }}
        QTableWidget {{
            gridline-color: {palette.border};
            alternate-background-color: {palette.raised};
        }}
        QHeaderView::section {{
            background: {palette.raised};
            color: {palette.secondary};
            border: 0;
            border-bottom: 1px solid {palette.border};
            padding: 9px 10px;
            font-weight: 600;
        }}
        QTableWidget::item {{
            padding: 7px 8px;
            border-bottom: 1px solid {palette.border};
        }}
        QTableWidget::item:selected {{
            background: {palette.selection_background};
            color: {palette.selection_text};
        }}
        QScrollBar:vertical {{
            background: {palette.background};
            width: 10px;
            margin: 2px;
        }}
        QScrollBar::handle:vertical {{
            background: {palette.border};
            border-radius: 4px;
            min-height: 24px;
        }}
        QScrollBar:horizontal {{
            background: {palette.background};
            height: 10px;
            margin: 2px;
        }}
        QScrollBar::handle:horizontal {{
            background: {palette.border};
            border-radius: 4px;
            min-width: 24px;
        }}
        QScrollBar::add-line, QScrollBar::sub-line,
        QScrollBar::add-page, QScrollBar::sub-page {{
            background: transparent;
            border: 0;
        }}
        QFrame#sidebar QScrollBar:vertical,
        QFrame#sidebar QScrollBar:horizontal {{
            background: {palette.sidebar};
        }}
        QLabel[badgeTone="ready"] {{
            color: {palette.success};
            background: {palette.success_surface};
            border: 1px solid {palette.success_border};
            border-radius: 10px;
        }}
        QLabel[badgeTone="warning"] {{
            color: {palette.warning};
            background: {palette.warning_surface};
            border: 1px solid {palette.warning_border};
            border-radius: 10px;
        }}
        QLabel[badgeTone="error"] {{
            color: {palette.error};
            background: {palette.error_surface};
            border: 1px solid {palette.error_border};
            border-radius: 10px;
        }}
        QLabel[badgeTone="info"] {{
            color: {palette.info};
            background: {palette.info_surface};
            border: 1px solid {palette.info_border};
            border-radius: 10px;
        }}
        QLabel[badgeTone="purple"] {{
            color: {palette.purple};
            background: {palette.purple_surface};
            border: 1px solid {palette.purple};
            border-radius: 10px;
        }}
        QLabel[badgeTone="storage"] {{
            color: {palette.amber};
            background: {palette.amber_surface};
            border: 1px solid {palette.warning_border};
            border-radius: 10px;
        }}
        QLabel[badgeTone="neutral"] {{
            color: {palette.secondary};
            background: {palette.raised};
            border: 1px solid {palette.border};
            border-radius: 10px;
        }}
        QFrame#toast {{
            background: {palette.raised};
            border: 1px solid {palette.border};
            border-radius: 9px;
        }}
        QStatusBar {{
            background: {palette.sidebar};
            color: {palette.secondary};
        }}
        QMenu {{
            background: {palette.surface};
            color: {palette.text};
            border: 1px solid {palette.border};
            padding: 4px;
        }}
        QMenu::item {{
            background: transparent;
            color: {palette.text};
            padding: 6px 24px 6px 10px;
        }}
        QMenu::item:selected {{
            background: {palette.navigation_selected};
            color: {palette.navigation_text};
        }}
        QMenu::item:disabled {{
            color: {palette.disabled_text};
        }}
        QToolTip {{
            background: {palette.raised};
            color: {palette.text};
            border: 1px solid {palette.border};
            padding: 5px;
        }}
    """


def apply_theme(app: QApplication, theme: str) -> Palette:
    palette = {
        "dark": DARK,
        "light": LIGHT,
        "graphite": GRAPHITE,
    }.get(theme, DARK)
    app.setPalette(_qt_palette(palette))
    app.setStyleSheet(stylesheet(theme))
    return palette
