from __future__ import annotations

from functools import lru_cache

from PySide6.QtCore import QByteArray, QSize, Qt
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtSvg import QSvgRenderer


PATHS = {
    "shield": '<path d="M12 2.5 20 5.7v5.5c0 5-3.4 8.5-8 10.3-4.6-1.8-8-5.3-8-10.3V5.7z"/><circle cx="12" cy="10" r="2"/><circle cx="8" cy="14" r="1"/><circle cx="16" cy="14" r="1"/><path d="m10.5 11.5-1.7 1.7m5.7-1.7 1.7 1.7"/>',
    "dashboard": '<path d="M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z"/>',
    "folder": '<path d="M2 6Q2 4 4 4H9L12 7H20Q22 7 22 9V18Q22 20 20 20H4Q2 20 2 18Z"/>',
    "download": '<path d="M12 3v12m-5-5 5 5 5-5M3 15v5h18v-5"/>',
    "archive": '<path d="M4 5h16v4H4z"/><path d="M6 9v11h12V9m-8 4h4"/>',
    "activity": '<path d="M2 12h5l3-8 4 16 3-8h5"/>',
    "folder_check": '<path d="M3 6.5A1.5 1.5 0 0 1 4.5 5H10l2 2h7.5A1.5 1.5 0 0 1 21 8.5v9a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z"/><path d="m9 14 2 2 4-4"/>',
    "history": '<path d="M3 11a9 9 0 1 1 2 7M3 5v6h6M12 7v5l4 2"/>',
    "audit": '<path d="M5 3h14v18H5z M9 8h6M9 12h6M9 16h4"/>',
    "settings": '<path d="M3 7h6m4 0h8M3 17h10m4 0h4M9 7a2 2 0 1 0 4 0a2 2 0 1 0-4 0M13 17a2 2 0 1 0 4 0a2 2 0 1 0-4 0"/>',
    "help": '<path d="M2 12a10 10 0 1 0 20 0a10 10 0 1 0-20 0M9 9a3 3 0 1 1 5 2l-2 2v1M12 17h.1"/>',
    "search": '<circle cx="10.8" cy="10.8" r="6.8"/><path d="m16 16 4.5 4.5"/>',
    "play": '<path d="m7 4 13 8-13 8z"/>',
    "stop": '<rect x="5" y="5" width="14" height="14" rx="2"/>',
    "plus": '<path d="M12 5v14m-7-7h14"/>',
    "open": '<path d="M13 4h7v7m0-7-9 9"/><path d="M19 13v6H5V5h6"/>',
    "refresh": '<path d="M20 7v5h-5M4 17v-5h5"/><path d="M5.5 9A7 7 0 0 1 18 6l2 2M4 16l2 2a7 7 0 0 0 12.5-3"/>',
    "check": '<path d="m5 12 4 4L19 6"/>',
    "shield_check": '<path d="M12 2.5 20 5.7v5.5c0 5-3.4 8.5-8 10.3-4.6-1.8-8-5.3-8-10.3V5.7z"/><path d="m8 12 2.5 2.5L16 9"/>',
    "cpu": '<rect x="5" y="5" width="14" height="14" rx="2"/><path d="M9 9h6v6H9zM9 1v4m6-4v4M9 19v4m6-4v4M1 9h4m-4 6h4m14-6h4m-4 6h4"/>',
    "memory": '<rect x="3" y="6" width="18" height="12" rx="2"/><path d="M7 10v4m4-4v4m4-4v4m4-4v4M7 3v3m5-3v3m5-3v3M7 18v3m5-3v3m5-3v3"/>',
    "disk": '<rect x="4" y="4" width="16" height="16" rx="2"/><path d="M8 4v6h8V4m-7 11h.01M16 15h.01"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "file": '<path d="M6 3h8l5 5v13H6z"/><path d="M14 3v6h5M9 13h7m-7 4h7"/>',
    "filter": '<path d="M3 5h18l-7 8v5l-4 2v-7z"/>',
    "layers": '<path d="M2 7l10-5 10 5-10 5z M2 12l10 5 10-5 M2 17l10 5 10-5"/>',
    "book": '<path d="M12 6Q7 3 2 5v15Q7 18 12 21Q17 18 22 20V5Q17 3 12 6v15"/>',
    "chevron": '<path d="m8 10 4 4 4-4"/>',
    "collapse": '<path d="M5 4h14a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z"/><path d="M9 4v16"/>',
    "info": '<path d="M2 12a10 10 0 1 0 20 0a10 10 0 1 0-20 0M12 11v6M12 7h.1"/>',
}


@lru_cache(maxsize=256)
def svg_icon(name: str, color: str = "#9AABC0", size: int = 20) -> QIcon:
    paths = PATHS.get(name, PATHS["info"])
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 24 24">'
        f'<g fill="none" stroke="{color}" stroke-width="1.8" stroke-linecap="round" '
        f'stroke-linejoin="round">{paths}</g></svg>'
    )
    renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
    pixmap = QPixmap(QSize(size * 3, size * 3))
    pixmap.fill(Qt.GlobalColor.transparent)
    from PySide6.QtGui import QPainter

    painter = QPainter(pixmap)
    renderer.render(painter)
    painter.end()
    pixmap.setDevicePixelRatio(3)
    return QIcon(pixmap)
