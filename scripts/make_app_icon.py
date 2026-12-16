"""Derive the application icon used at run time from the original artwork.

Run from the project root after replacing the artwork, then run
``python scripts/build_resources.py``.

The copy is trimmed to the rounded square, which also removes the stray
pixels left around it, and reduced to 256 pixels.
"""

from pathlib import Path

from PySide6.QtCore import QRect, QRectF, Qt
from PySide6.QtGui import QImage, QPainter, QPainterPath

FOLDER = Path(__file__).parents[1] / "assets" / "img"
SOURCE = FOLDER / "my_secure_password_icon.png"
OUTPUT = FOLDER / "app_icon.png"

# Position of the rounded square inside the 1254 pixel artwork.
SHAPE = QRectF(108, 128, 1035, 1017)
CORNER = 235
SIZE = 256


def main() -> None:
    """Write the trimmed and reduced icon."""
    source = QImage(str(SOURCE))
    if source.isNull():
        raise SystemExit(f"cannot read {SOURCE}")
    clipped = QImage(source.size(), QImage.Format.Format_ARGB32_Premultiplied)
    clipped.fill(Qt.GlobalColor.transparent)
    painter = QPainter(clipped)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    path = QPainterPath()
    path.addRoundedRect(SHAPE, CORNER, CORNER)
    painter.setClipPath(path)
    painter.drawImage(0, 0, source)
    painter.end()
    side = round(max(SHAPE.width(), SHAPE.height()))
    center = SHAPE.center().toPoint()
    square = QRect(center.x() - side // 2, center.y() - side // 2, side, side)
    reduced = clipped.copy(square).scaled(
        SIZE,
        SIZE,
        Qt.AspectRatioMode.IgnoreAspectRatio,
        Qt.TransformationMode.SmoothTransformation,
    )
    if not reduced.save(str(OUTPUT)):
        raise SystemExit(f"cannot write {OUTPUT}")


if __name__ == "__main__":
    main()
