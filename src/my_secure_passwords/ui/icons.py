"""The predefined icons of categories and credentials.

The drawings are Lucide 1.93.0 icons (ISC license, see assets/icons/LICENSE)
compiled into the Qt resources. While an
image is not available, a tile with the first letter of its name is used.
"""

from PySide6.QtCore import QByteArray, QFile, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QApplication

from my_secure_passwords.core.vault_service import (  # noqa: F401
    DEFAULT_CATEGORY_ICON,
    DEFAULT_CREDENTIAL_ICON,
)
from my_secure_passwords.ui import resources_rc  # noqa: F401
from my_secure_passwords.ui.theme import colors

ICON_NAMES = tuple(
    """
    folder folder-open key-round key lock shield shield-check globe mail
    at-sign user users user-round id-card credit-card wallet landmark
    piggy-bank banknote shopping-cart shopping-bag store briefcase
    building house car plane hotel graduation-cap book-open heart
    heart-pulse gamepad-2 list-music film tv camera smartphone laptop monitor
    server database cloud wifi router terminal code message-circle phone
    star book bookmark calendar clock gift tag file-text printer
    hard-drive cpu bot fingerprint-pattern badge-check receipt coins
    chart-line utensils coffee dumbbell bus train-front ship map-pin
    paw-print school hospital pill wrench settings headphones
    message-square
    apple baby bed bitcoin brush bug cake cat church clapperboard compass
    cookie crown dog droplet factory flame flower fuel guitar hammer
    hand-coins handshake lamp leaf lightbulb map medal mountain newspaper
    palette pizza rocket scale shirt sun trophy tent gem
    """.split()
)
# Drawings of buttons, not offered for categories and credentials.
UI_ICON_NAMES = tuple(
    """
    copy external-link eye eye-off save x folder-plus
    user-round-plus rotate-ccw-key archive-restore file-down file-up
    hard-drive-download info keyboard refresh-cw trash paperclip
    """.split()
)

_SIZE = 48


def icon(name: str, color_name: str | None = None) -> QIcon:
    """Return the icon of a name, by default in the color of the theme."""
    color = QColor(color_name or colors()["icon"])
    pixmap = QPixmap(_SIZE, _SIZE)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    source = QFile(f":/icons/{name}.svg")
    if name in ICON_NAMES + UI_ICON_NAMES and source.open(
        QFile.OpenModeFlag.ReadOnly
    ):
        svg = bytes(source.readAll()).replace(
            b"currentColor", color.name().encode("ascii")
        )
        QSvgRenderer(QByteArray(svg)).render(
            painter, QRectF(0, 0, _SIZE, _SIZE)
        )
    else:
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(color)
        painter.drawRoundedRect(QRectF(4, 4, 40, 40), 10, 10)
        painter.setPen(QColor("white"))
        font = painter.font()
        font.setPixelSize(24)
        font.setBold(True)
        painter.setFont(font)
        painter.drawText(
            pixmap.rect(), Qt.AlignmentFlag.AlignCenter, name[:1].upper()
        )
    painter.end()
    return QIcon(pixmap)


def menu_icon(name: str) -> QIcon:
    """Return an icon for a menu, in the text color of the system menus."""
    return icon(name, QApplication.palette().windowText().color().name())


def app_icon() -> QIcon:
    """Return the icon of the application."""
    return QIcon(":/images/app_icon.png")
