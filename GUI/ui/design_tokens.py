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
    background="#101827",
    content_background="#101827",
    sidebar="#192438",
    surface="#192438",
    raised="#233149",
    input_background="#233149",
    disabled_background="#233149",
    disabled_text="#8293A8",
    text="#ECF2FD",
    secondary="#AFBED4",
    muted="#AFBED4",
    accent="#245ADB",
    accent_secondary="#85BAFF",
    accent_hover="#1748BA",
    accent_pressed="#192438",
    primary_button_text="#FFFFFF",
    error_button_text="#FFFFFF",
    navigation_selected="#223E65",
    navigation_hover="#233149",
    navigation_text="#85BAFF",
    focus="#85BAFF",
    cpu="#71AFFF",
    memory="#41D2BC",
    storage="#C5A1FF",
    chart_extra="#AFBED4",
    info="#76BCFF",
    purple="#C5A1FF",
    amber="#F7CD74",
    success="#41D2BC",
    warning="#F7CD74",
    error="#FF8B83",
    info_surface="#233E65",
    purple_surface="#30294B",
    amber_surface="#493B24",
    success_surface="#153A37",
    warning_surface="#493B24",
    error_surface="#4B2D36",
    info_border="#3B5C8D",
    success_border="#237D72",
    warning_border="#816532",
    error_border="#8A4554",
    selection_background="#223E65",
    selection_text="#ECF2FD",
    border="#304057",
    grid="#304057",
)

LIGHT = Palette(
    background="#F3F6FB",
    content_background="#F3F6FB",
    sidebar="#FFFFFF",
    surface="#FFFFFF",
    raised="#F6F8FC",
    input_background="#F6F8FC",
    disabled_background="#F6F8FC",
    disabled_text="#68788D",
    text="#14253E",
    secondary="#596C85",
    muted="#596C85",
    accent="#245ADB",
    accent_secondary="#245ADB",
    accent_hover="#1748BA",
    accent_pressed="#FFFFFF",
    primary_button_text="#FFFFFF",
    error_button_text="#FFFFFF",
    navigation_selected="#E7EFFF",
    navigation_hover="#F0F4FA",
    navigation_text="#245ADB",
    focus="#245ADB",
    cpu="#245ADB",
    memory="#078474",
    storage="#7543CF",
    chart_extra="#596C85",
    info="#245ADB",
    purple="#7543CF",
    amber="#8A5A13",
    success="#078474",
    warning="#9A5A08",
    error="#C74752",
    info_surface="#E7EFFF",
    purple_surface="#F0EAFE",
    amber_surface="#FEF3C7",
    success_surface="#E1F6ED",
    warning_surface="#FFF1D9",
    error_surface="#FCE8E8",
    info_border="#C5D7F4",
    success_border="#C4EADB",
    warning_border="#F0D8A8",
    error_border="#EBC4C6",
    selection_background="#E7EFFF",
    selection_text="#14253E",
    border="#DEE6F0",
    grid="#DEE6F0",
)

GRAPHITE = Palette(
    background="#302C2C",
    content_background="#34312F",
    sidebar="#2B2929",
    surface="#393635",
    raised="#4A4543",
    input_background="#4A4543",
    disabled_background="#393635",
    disabled_text="#AAA59B",
    text="#FFFAF6",
    secondary="#DFD4CC",
    muted="#DFD4CC",
    accent="#FF916C",
    accent_secondary="#FFB39A",
    accent_hover="#FFAC89",
    accent_pressed="#91361F",
    primary_button_text="#271811",
    error_button_text="#271811",
    navigation_selected="#674335",
    navigation_hover="#4A4543",
    navigation_text="#FFAE8E",
    focus="#FFB39A",
    cpu="#FFAB80",
    memory="#70E0BA",
    storage="#F7CD74",
    chart_extra="#DFD4CC",
    info="#FFB39A",
    purple="#D1B3E8",
    amber="#F7CD74",
    success="#70E0BA",
    warning="#F7CD74",
    error="#FF9A8D",
    info_surface="#4A4543",
    purple_surface="#494143",
    amber_surface="#4A412F",
    success_surface="#173E36",
    warning_surface="#49371F",
    error_surface="#493A37",
    info_border="#655C56",
    success_border="#527956",
    warning_border="#8A7042",
    error_border="#A86158",
    selection_background="#674335",
    selection_text="#FFAE8E",
    border="#655C56",
    grid="#655C56",
)

EMBER_GLASS = GRAPHITE


SAMPLE_INTERVAL_MS = 1000
SAMPLE_HISTORY = 182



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
    glass = theme in {"graphite", "ember glass", "ember_glass"}
    dark = glass or theme == "dark"
    palette = GRAPHITE if glass else DARK if dark else LIGHT
    bg, surf, fg = palette.background, palette.surface, palette.text
    edge, mut, soft = palette.border, palette.muted, palette.raised
    sel, blue = palette.navigation_selected, palette.navigation_text
    light_scrollbars = theme == "light"
    scrollbar_handle = "#8492A6" if light_scrollbars else edge
    secondary_normal = "#E8F0FE" if light_scrollbars else soft
    secondary_hover = "#DCE8FF" if light_scrollbars else sel
    secondary_pressed = "#CBDDFF" if light_scrollbars else edge
    secondary_text = "#245ADB" if light_scrollbars else fg
    secondary_border = "#245ADB" if light_scrollbars else edge
    dropdown_closed = "#E8F0FE" if light_scrollbars else soft
    scrollbar_state_rules = ""
    if light_scrollbars:
        scrollbar_state_rules = """
        QScrollBar::handle:vertical:hover,QScrollBar::handle:horizontal:hover {background:#64748B;}
        QScrollBar::handle:vertical:pressed,QScrollBar::handle:horizontal:pressed {background:#475569;}
        """
    sel, blue = palette.navigation_selected, palette.navigation_text
    css=f"""
    QWidget {{font: 13px "Segoe UI"; color:{fg};}}
    QMainWindow,QScrollArea,QScrollArea>QWidget>QWidget,QFrame#body {{background:{bg};border:none}}
    QDialog,QFrame#side,QFrame#top,QMenu,QComboBox QAbstractItemView {{background:{surf};}}
    QFrame#side {{border-right:1px solid {edge}}} QFrame#top {{border-bottom:1px solid {edge}}}
    QFrame#panel {{background:{surf};border:1px solid {edge};border-radius:15px;}}
    QLabel {{background:transparent;border:none}}
    QLabel#title {{font-size:25px;font-weight:650;}} QLabel#brand {{font-size:22px;font-weight:700;}}
    QLabel#section {{font-size:16px;font-weight:600}} QLabel#metric {{font-size:23px;font-weight:600;}}
    QLabel#mut {{color:{mut};font-size:12px}} QLabel#group {{font-size:10px;color:{mut};font-weight:600;letter-spacing:1px;padding:9px 10px 3px}}
    QLabel#tag {{background:{sel};color:{blue};border-radius:10px;padding:4px 9px;font-size:11px;font-weight:600}}
    QPushButton,QComboBox,QLineEdit,QTextEdit {{background:{surf};border:1px solid {edge};border-radius:9px;padding:7px 12px;min-height:18px}}
    QLineEdit,QTextEdit {{background:{soft};selection-background-color:#275ada}}
    QComboBox {{padding-right:22px;background:{dropdown_closed};}} 
    QPushButton {{font-weight:500}} QPushButton:disabled {{color:{mut};background:{soft}}}
    QPushButton[buttonRole="secondary"] {{
        background:{secondary_normal};
        color:{secondary_text};
        border:1px solid {secondary_border};
        border-radius:9px;
        padding:8px 15px;
        font-weight:600;
    }}
    QPushButton[buttonRole="secondary"]:hover {{
        background:{secondary_hover};
        color:{secondary_text};
        border:1px solid {secondary_border};
    }}
    QPushButton[buttonRole="secondary"]:pressed {{
        background:{secondary_pressed};
        color:{secondary_text};
        border:1px solid {secondary_border};
    }}
    QPushButton[buttonRole="fold"] {{padding:0;border:0;background:transparent;border-radius:9px}}
    QPushButton[buttonRole="fold"]:hover,QPushButton[buttonRole="fold"]:focus {{background:{sel};border:1px solid {blue}}}
    QLabel#metric {{font-size:15px;font-weight:600}}
    QPushButton[buttonRole="profileCard"] {{background:{surf};border:1px solid {edge};border-radius:9px;padding:0;color:{fg}}}
    QPushButton[buttonRole="profileCard"]:hover,QPushButton[buttonRole="profileCard"]:focus {{background:{soft};border:1px solid {blue}}}
    QPushButton[buttonRole="profileCard"]:checked {{background:{surf};border:2px solid {blue}}}
    QPushButton[buttonRole="nav"] {{text-align:left;padding:7px 11px;border:0;background:transparent}}
    QPushButton[buttonRole="link"] {{background:transparent;color:{blue};border:0;font-weight:600}}
    QPushButton:hover,QPushButton[buttonRole="nav"]:hover,QPushButton[buttonRole="link"]:hover,QMenu::item:selected {{background:{soft};color:{blue}}}
    QPushButton[buttonRole="nav"]:checked,QPushButton#mode:checked {{color:{blue};background:{sel};font-weight:600}}
    QPushButton[buttonRole="primary"] {{background:#245adb;color:white;border:1px solid #245adb;font-weight:600;padding:8px 15px}}
    QPushButton[buttonRole="primary"]:hover {{background:#1748ba}} QPushButton[buttonRole="danger"] {{color:#ce414a;border:1px solid #dc777e}}
    QLineEdit:focus,QTextEdit:focus,QPushButton:focus {{border:1px solid {blue}}}
    QTableWidget {{background:{surf};border:0;outline:0;selection-background-color:{sel};selection-color:{fg}}}
    QTableWidget::item {{padding:0px 10px;border:0;border-bottom:1px solid {edge}}}
    QTableWidget::item:hover {{background:{soft}}} QHeaderView {{background:{soft};border:none}}
    QHeaderView::section {{background:{soft};color:{mut};border:0;padding:0 11px;font-size:12px;font-weight:600}}
    QTreeWidget#tableOutputs {{background:{surf};border:0;outline:0;selection-background-color:{sel};selection-color:{fg}}}
    QTreeWidget#tableOutputs::item {{padding:0px 10px;border:0;border-bottom:1px solid {edge}}}
    QTreeWidget#tableOutputs::item:hover {{background:{soft}}}
    QTreeWidget#tableOutputs QHeaderView::section {{background:{soft};color:{mut};border:0;padding:0 11px;font-size:12px;font-weight:600}}
    QMenu::item {{padding:7px 18px}} QProgressBar {{background:{edge};border:0;border-radius:5px;max-height:10px}}
    QProgressBar::chunk {{background:#3275ee;border-radius:5px}}
    QScrollBar:vertical {{background:{bg};width:9px}} QScrollBar::handle:vertical {{background:{scrollbar_handle};min-height:30px;border-radius:4px}}
    QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical {{height:0}}
    QLabel#verified,QLabel#review,QLabel#unchecked {{border-radius:9px;padding:4px 10px;font-weight:600}}
    QLabel#verified {{background:{'#173e36' if dark else '#e1f6ed'};color:{'#7ee7c2' if dark else '#086548'}}}
    QLabel#review {{background:{'#49371f' if dark else '#fff1d9'};color:{'#ffd183' if dark else '#8a4708'}}}
    QLabel#unchecked {{background:{soft};color:{mut}}}
    QMenu {{border:1px solid {edge};border-radius:13px;padding:6px;background:{surf}}}
    QMenu::item {{border-radius:8px;padding:11px 24px 11px 32px;}}
    QMenu::item:checked {{padding-right:36px}}
    QMenu::item:selected {{background:{sel};color:{blue}}}
    QMenu#themeChoiceMenu {{border:1px solid {edge};border-radius:11px;padding:6px;background:{surf}}}
    QMenu#themeChoiceMenu::item {{margin:2px 4px;padding:8px 13px;min-height:22px;border-radius:7px}}
    QMenu#themeChoiceMenu::indicator {{width:0;height:0}}
    QMenu#themeChoiceMenu::item:checked {{background:{sel};color:{blue};font-weight:600}}
    QMenu#themeChoiceMenu::item:checked:selected {{background:{sel};color:{blue};font-weight:600}}
    QComboBox#comboGraphInterval {{background:{dropdown_closed};padding:7px 30px 7px 12px;min-height:20px}}
    QComboBox#comboGraphInterval::drop-down {{width:28px;border:0;background:transparent}}
    QComboBox#comboGraphInterval::down-arrow {{image:none;width:0;height:0}}
    QComboBox#comboGraphInterval QAbstractItemView {{background:{surf};color:{fg};border:1px solid {edge};border-radius:10px;padding:5px;outline:0;}}
    QComboBox#comboGraphInterval QAbstractItemView::item {{min-height:24px;padding:7px 10px;border-radius:7px;}}
    QComboBox#comboGraphInterval QAbstractItemView::item:hover,
    QComboBox#comboGraphInterval QAbstractItemView::item:selected {{background:{sel};color:{blue};}}
    QComboBox#comboMonitorFilter {{background:{dropdown_closed};color:{fg};border:1px solid {edge};border-radius:10px;padding:7px 30px 7px 12px;min-height:20px;}}
    QComboBox#comboMonitorFilter:hover {{border-color:{blue};}}
    QComboBox#comboMonitorFilter:focus {{border:1px solid {blue};}}
    QComboBox#comboMonitorFilter::drop-down {{width:28px;border:0;background:transparent;}}
    QComboBox#comboMonitorFilter::down-arrow {{image:none;width:0;height:0;}}
    QComboBox#comboMonitorFilter QAbstractItemView {{background:{surf};color:{fg};border:1px solid {edge};border-radius:10px;padding:5px;outline:0;}}
    QComboBox#comboMonitorFilter QAbstractItemView::item {{min-height:24px;padding:7px 10px;border-radius:7px;}}
    QComboBox#comboMonitorFilter QAbstractItemView::item:hover,
    QComboBox#comboMonitorFilter QAbstractItemView::item:selected {{background:{sel};color:{blue};}}
    QDialog#caseSelectionDialog {{background:{surf};}}
    QDialog#acquisitionSelectionDialog {{background:{surf};border:1px solid {edge};border-radius:14px;padding:4px}}
    QDialog#readinessCheckDialog {{background:{surf};border:1px solid {edge};border-radius:14px}}
    QTableWidget#readinessCheckTable {{background:{surf};border:1px solid {edge};gridline-color:{edge};border-radius:10px}}
    QTableWidget#readinessCheckTable::item {{padding:8px 10px;border:0}}
    QComboBox#comboOutputCase,QComboBox#comboOutputRun {{
        background:{dropdown_closed};color:{fg};border:1px solid {edge};border-radius:10px;
        padding:8px 34px 8px 12px;min-height:38px;
    }}
    QComboBox#comboOutputCase:hover,QComboBox#comboOutputRun:hover {{
        border:1px solid {blue};
    }}
    QComboBox#comboOutputCase::drop-down,QComboBox#comboOutputRun::drop-down {{
        width:32px;border:0;background:transparent;
    }}
    QComboBox#comboOutputCase QAbstractItemView,QComboBox#comboOutputRun QAbstractItemView {{
        background:{surf};color:{fg};border:1px solid {edge};border-radius:10px;
        padding:5px;outline:0;
    }}
    QComboBox#comboOutputCase QAbstractItemView::item,QComboBox#comboOutputRun QAbstractItemView::item {{
        min-height:30px;padding:6px 10px;border-radius:7px;
    }}
    QComboBox#comboOutputCase QAbstractItemView::item:hover,
    QComboBox#comboOutputCase QAbstractItemView::item:selected,
    QComboBox#comboOutputRun QAbstractItemView::item:hover,
    QComboBox#comboOutputRun QAbstractItemView::item:selected {{
        background:{sel};color:{blue};
    }}
    QListWidget#caseSelectionList {{background:{soft};color:{fg};border:1px solid {edge};border-radius:10px;padding:5px;outline:0;}}
    QListWidget#caseSelectionList::item {{padding:7px 10px;border-bottom:1px solid {edge};border-radius:7px;}}
    QListWidget#caseSelectionList::item:hover {{background:{sel};}}
    QListWidget#caseSelectionList::item:selected {{background:{sel};color:{blue};font-weight:600;}}
    QPushButton[buttonRole="casePick"] {{background:{dropdown_closed};border:1px solid {edge};border-radius:16px;padding:8px 34px 8px 14px;font-weight:600}}
    QPushButton[buttonRole="casePick"]:hover,QPushButton[buttonRole="casePick"]:focus {{background:{sel};color:{blue};border-color:{blue}}}
    QToolButton#caseRunToggle {{background:transparent;color:{fg};border:0;padding:4px 2px;text-align:left;font-weight:600;}}
    QToolButton#caseRunToggle:hover,QToolButton#caseRunToggle:focus {{color:{blue};}}
    QFrame#field {{background:{soft};border:1px solid {edge};border-radius:10px}}
    QLabel#fieldValue {{font-weight:600;color:{fg};}}
    QLabel#legend {{border:1px solid {edge};border-radius:7px;padding:4px 9px;background:{soft};}}
    QToolTip {{background:{surf};color:{fg};border:1px solid {edge};padding:5px}}
    """
    if dark:css=css.replace('#ce414a','#ffa6a8')
    if glass:
        css=css.replace('#245adb','#ac4023').replace('#1748ba','#91361f').replace('#3275ee','#fc8a60').replace('#275ada','#a54122')
        css+="""
     QFrame#body {background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #242528,stop:0.48 #46413f,stop:1 #765243);}
     QFrame#panel {background:rgba(54,50,49,199);border:1px solid rgba(255,245,235,53);border-radius:18px;}
     QFrame#field {background:rgba(255,249,246,20);}
     QFrame#side,QFrame#top {background:#2b2929;}
     QPushButton[buttonRole="primary"] {background:#ff916c;color:#271811;border-color:#ff916c}
     QPushButton[buttonRole="primary"]:hover {background:#ffac89;border-color:#ffac89;}
     """

    disabled = palette.disabled_background if glass else surf
    primary_disabled = palette.disabled_background if glass else soft
    return css + f"""
        QStackedWidget, QStackedWidget > QWidget {{background: {bg}; border: none;}}
        QFrame#navigation, QScrollArea#navScroll, QScrollArea#navScroll > QWidget,
        QScrollArea#navScroll > QWidget > QWidget {{background: {palette.sidebar}; border: none;}}
        QFrame#surfaceCard, QFrame#metricCard, QFrame#emptyState, QFrame#notificationToast {{
            background: {surf}; border: 1px solid {edge}; border-radius: 15px;
        }}
        QLabel#sectionTitle {{font-size:16px; font-weight:600;}}
        QLabel#latestAcquisitionValue {{color:{fg};font-weight:600;}}
        QLabel#latestAcquisitionTotal {{color:{fg};font-size:14px;font-weight:650;}}
        QLabel#secondaryText {{font-size:12px; color:{mut};}}
        QLabel#error {{color:{palette.error};background:{palette.error_surface};padding:4px 10px;border-radius:9px;}}
        QPlainTextEdit, QTextBrowser, QListWidget, QTreeWidget, QSpinBox {{
            background:{soft}; border:1px solid {edge}; border-radius:9px; padding:6px;
        }}
        QPlainTextEdit QWidget#qt_scrollarea_viewport {{
            background: {soft};
        }}
        QPlainTextEdit:disabled QWidget#qt_scrollarea_viewport {{
            background: {palette.disabled_background};
        }}
        QPushButton:disabled {{
            background: {disabled};
            color:{palette.disabled_text};
        }}
        QPushButton[buttonRole="primary"]:disabled {{
            background: {primary_disabled};
            color:{palette.disabled_text}; border-color:{edge};
        }}
        QPushButton:focus {{
            border-color: {palette.focus};
        }}
        QPushButton[buttonRole="nav"]:focus, QComboBox:focus, QPlainTextEdit:focus {{
            border:1px solid {palette.focus};
        }}
        QPushButton[buttonRole="chip"] {{
            background:{sel};color:{blue};border:0;border-radius:10px;padding:4px 12px;min-height:26px;
            font-size:11px;font-weight:600;
        }}
        QPushButton[buttonRole="chip"]:hover, QPushButton[buttonRole="chip"]:focus {{
            border:1px solid {blue};
        }}
        QGroupBox {{border:1px solid {edge};border-radius:9px;margin-top:10px;padding:8px;}}
        QGroupBox::title {{subcontrol-origin:margin;padding:0 6px;}}
        QTabWidget::pane {{border:1px solid {edge};background:{surf};}}
        QTabBar::tab {{background:{soft};color:{mut};padding:8px 12px;border:0;}}
        QTabBar::tab:selected {{background:{sel};color:{blue};}}
        QDialog#artifactDetailsDialog QTabWidget::pane {{
            background:transparent; border:1px solid transparent;
        }}
        QDialog#artifactDetailsDialog QStackedWidget {{background:transparent;}}
        QDialog#artifactDetailsDialog QTabBar::tab {{
            background:{soft}; color:{fg}; border:1px solid {edge}; border-radius:9px;
            padding:4px 7px; margin:0 4px 6px 0;
        }}
        QDialog#artifactDetailsDialog QTabBar::tab:hover {{
            border-color:{blue}; color:{blue};
        }}
        QDialog#artifactDetailsDialog QTabBar::tab:selected {{
            background:{sel}; color:{blue}; border-color:{blue};
        }}
        QDialog#artifactDetailsDialog QTextBrowser {{
            background:{soft}; color:{fg}; border:1px solid {edge}; border-radius:10px;
            padding:6px;
        }}
        QDialog#artifactDetailsDialog QTextBrowser:focus {{border-color:{palette.focus};}}
        QDialog#artifactDetailsDialog QScrollBar:vertical {{background:transparent;}}
        QDialog#artifactDetailsDialog QPushButton[buttonRole="secondary"]:hover,
        QDialog#artifactDetailsDialog QPushButton:focus {{border-color:{palette.focus};}}
        QPlainTextEdit#textDiagnostics {{font-family:Consolas,monospace;}}
        QScrollBar:horizontal {{background:{bg};height:10px;}}
        QScrollBar::handle:horizontal {{background:{scrollbar_handle};min-width:30px;border-radius:4px;}}
        QScrollBar::sub-line:horizontal, QScrollBar::add-line:horizontal {{width:0;}}
        QTableWidget#caseDetailsTable {{
            border:1px solid {edge};
            gridline-color:{edge};
        }}
        QTableWidget#caseDetailsTable::item {{border:0;padding:0px 10px;}}
        QTableWidget#caseDetailsTable QHeaderView {{border:0;}}
        QTableWidget#caseDetailsTable QHeaderView::section {{
            border:0;
            border-right:1px solid {edge};
            border-bottom:1px solid {edge};
        }}
        QAbstractItemView {{selection-background-color:{sel};selection-color:{fg};}}
    """ + scrollbar_state_rules


def apply_theme(app: QApplication, theme: str) -> Palette:
    normalized_theme = "ember_glass" if theme in {"graphite", "ember glass", "ember_glass"} else theme
    palette = {
        "dark": DARK,
        "light": LIGHT,
        "ember_glass": GRAPHITE,
    }.get(normalized_theme, DARK)
    css = stylesheet(normalized_theme)
    if app.styleSheet() != css:
        app.setStyleSheet("")
        app.setPalette(_qt_palette(palette))
        app.setStyleSheet(css)
    return palette
