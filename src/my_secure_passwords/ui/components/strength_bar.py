"""Bar that shows the security score of a password."""

from PySide6.QtGui import QColor
from PySide6.QtWidgets import QHBoxLayout, QLabel, QProgressBar, QWidget

from my_secure_passwords.core.strength import MAX_SCORE, password_score


def score_color(score: int) -> QColor:
    """Return a color going from red (0) to green (maximum)."""
    return QColor.fromHsv(120 * score // MAX_SCORE, 210, 200)


class StrengthBar(QWidget):
    """A colored bar with the score written next to it."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.score = 0
        self._bar = QProgressBar()
        self._bar.setRange(0, MAX_SCORE)
        self._bar.setTextVisible(False)
        self._bar.setFixedHeight(8)
        self._label = QLabel()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self._bar, 1)
        layout.addWidget(self._label)
        self.set_password("")

    def set_password(self, password: str) -> None:
        """Rate a password and repaint the bar."""
        self.score = password_score(password)
        self._bar.setValue(self.score)
        self._bar.setStyleSheet(
            "QProgressBar { border: none; border-radius: 4px; "
            "background: palette(mid); } "
            "QProgressBar::chunk { border-radius: 4px; "
            f"background: {score_color(self.score).name()}; }}"
        )
        self._label.setText(f"{self.score}/{MAX_SCORE}")
