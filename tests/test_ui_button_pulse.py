"""Tests of the pulse that shows a button was clicked or activated."""

import pytest
from PySide6.QtCore import (
    QAbstractAnimation,
    QCoreApplication,
    QEvent,
    Qt,
)
from PySide6.QtGui import QKeyEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QCheckBox,
    QLabel,
    QLineEdit,
    QPushButton,
    QToolBar,
    QToolButton,
    QWidget,
)

from my_secure_passwords.ui import theme
from my_secure_passwords.ui.components.button_pulse import (
    DURATION_MS,
    SMALLEST_SCALE,
    ButtonPulse,
    PulseEffect,
    install_button_pulse,
    pulse,
)

MIDDLE_OF_PULSE_MS = round(DURATION_MS * 0.4)
PULSE_KEYS = (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter)
LEFT = Qt.MouseButton.LeftButton
RIGHT = Qt.MouseButton.RightButton


@pytest.fixture
def pulse_filter(qapp):
    """Install the pulse filter for one test and remove it afterwards.

    The application is shared by all the tests, so the filter must not
    stay installed once the test that needs it is over.
    """
    watcher = install_button_pulse(qapp)
    yield watcher
    qapp.removeEventFilter(watcher)
    watcher.deleteLater()


@pytest.fixture
def window(qapp, qtbot, pulse_filter):
    """Return a shown window with the blue style sheet to hold widgets."""
    qapp.setStyleSheet(theme.style_sheet(qapp.styleHints().colorScheme()))
    widget = QWidget()
    qtbot.addWidget(widget)
    widget.resize(300, 200)
    widget.show()
    qtbot.waitExposed(widget)
    return widget


def _add(window, widget_class, row=0):
    """Place a widget with the text "Save" in a row of the window."""
    widget = widget_class("Save", window)
    widget.setGeometry(10, 10 + row * 40, 120, 30)
    widget.show()
    return widget


# Starting a pulse


def test_left_click_starts_a_pulse(window):
    button = _add(window, QPushButton)
    QTest.mouseClick(button, LEFT)
    assert isinstance(button.graphicsEffect(), PulseEffect)


@pytest.mark.parametrize("key", PULSE_KEYS)
def test_space_and_enter_start_a_pulse(window, key):
    button = _add(window, QPushButton)
    button.setFocus()
    QTest.keyClick(button, key)
    assert isinstance(button.graphicsEffect(), PulseEffect)


@pytest.mark.parametrize("key", (Qt.Key.Key_A, Qt.Key.Key_Escape))
def test_other_keys_do_not_start_a_pulse(window, key):
    button = _add(window, QPushButton)
    button.setFocus()
    QTest.keyClick(button, key)
    assert button.graphicsEffect() is None


def test_key_auto_repeat_does_not_start_a_pulse(window):
    button = _add(window, QPushButton)
    event = QKeyEvent(
        QEvent.Type.KeyPress,
        Qt.Key.Key_Space,
        Qt.KeyboardModifier.NoModifier,
        " ",
        True,
        1,
    )
    ButtonPulse().eventFilter(button, event)
    assert button.graphicsEffect() is None


def test_right_click_does_not_start_a_pulse(window):
    button = _add(window, QPushButton)
    QTest.mouseClick(button, RIGHT)
    assert button.graphicsEffect() is None


def test_disabled_button_does_not_start_a_pulse(window):
    button = _add(window, QPushButton)
    button.setEnabled(False)
    QTest.mouseClick(button, LEFT)
    assert button.graphicsEffect() is None


@pytest.mark.parametrize("widget_class", [QCheckBox, QLabel, QLineEdit])
def test_other_widgets_do_not_start_a_pulse(window, widget_class):
    widget = _add(window, widget_class)
    QTest.mouseClick(widget, LEFT)
    QTest.keyClick(widget, Qt.Key.Key_Space)
    assert widget.graphicsEffect() is None


def test_toolbar_buttons_pulse(qtbot, pulse_filter):
    toolbar = QToolBar()
    qtbot.addWidget(toolbar)
    action = toolbar.addAction("New")
    toolbar.show()
    qtbot.waitExposed(toolbar)
    button = toolbar.widgetForAction(action)
    assert isinstance(button, QToolButton)
    QTest.mouseClick(button, LEFT)
    assert isinstance(button.graphicsEffect(), PulseEffect)


# Shape and end of the pulse


def test_pulse_shrinks_to_the_smallest_scale_and_comes_back(window, qtbot):
    button = _add(window, QPushButton)
    pulse(button)
    effect = button.graphicsEffect()
    animation = effect.animation
    animation.setCurrentTime(0)
    assert effect.scale == pytest.approx(1.0)
    animation.setCurrentTime(MIDDLE_OF_PULSE_MS)
    assert effect.scale == pytest.approx(SMALLEST_SCALE)
    for time in range(0, DURATION_MS, 20):
        animation.setCurrentTime(time)
        assert SMALLEST_SCALE - 1e-9 <= effect.scale <= 1 + 1e-9, time
    animation.setCurrentTime(round(DURATION_MS * 0.7))
    assert SMALLEST_SCALE < effect.scale < 1.0
    qtbot.waitUntil(lambda: button.graphicsEffect() is None, timeout=2000)


def test_pulse_effect_is_removed_when_it_ends(window, qtbot):
    button = _add(window, QPushButton)
    pulse(button)
    qtbot.waitUntil(lambda: button.graphicsEffect() is None, timeout=2000)
    pulse(button)
    assert isinstance(button.graphicsEffect(), PulseEffect)


def test_second_pulse_does_not_restart_a_running_one(window):
    button = _add(window, QPushButton)
    pulse(button)
    effect = button.graphicsEffect()
    pulse(button)
    assert button.graphicsEffect() is effect
    assert effect.animation.state() == QAbstractAnimation.State.Running


def test_drawing_in_the_middle_of_a_pulse_is_smaller(window):
    button = _add(window, QPushButton)
    middle = button.height() // 2
    normal = button.grab().toImage()
    pulse(button)
    button.graphicsEffect().animation.setCurrentTime(MIDDLE_OF_PULSE_MS)
    pulsed = button.grab().toImage()
    assert normal.pixelColor(0, middle).alpha() == 255
    assert pulsed.pixelColor(0, middle).alpha() == 0
    assert pulsed.pixelColor(button.width() - 1, middle).alpha() == 0
    assert pulsed.pixelColor(button.width() // 2, middle).alpha() == 255


# Clicks during a pulse


def test_click_still_emits_clicked(window, qtbot):
    button = _add(window, QPushButton)
    with qtbot.waitSignal(button.clicked, timeout=1000):
        QTest.mouseClick(button, LEFT)
    assert isinstance(button.graphicsEffect(), PulseEffect)


def test_key_still_emits_clicked(window, qtbot):
    button = _add(window, QPushButton)
    button.setFocus()
    with qtbot.waitSignal(button.clicked, timeout=1000):
        QTest.keyClick(button, Qt.Key.Key_Space)
    assert isinstance(button.graphicsEffect(), PulseEffect)


def test_click_during_a_pulse_still_emits_clicked(window):
    button = _add(window, QPushButton)
    clicks = []
    button.clicked.connect(lambda: clicks.append(True))
    QTest.mouseClick(button, LEFT)
    effect = button.graphicsEffect()
    QTest.mouseClick(button, LEFT)
    assert len(clicks) == 2
    assert button.graphicsEffect() is effect
    assert effect.animation.state() == QAbstractAnimation.State.Running


# Lifetime of the button


def test_button_destroyed_during_a_pulse_is_safe(window, qtbot):
    button = _add(window, QPushButton)
    pulse(button)
    button.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    qtbot.wait(DURATION_MS + 100)


def test_filter_consumes_no_event(window):
    button = _add(window, QPushButton)
    event = QKeyEvent(
        QEvent.Type.KeyPress,
        Qt.Key.Key_Space,
        Qt.KeyboardModifier.NoModifier,
        " ",
    )
    assert ButtonPulse().eventFilter(button, event) is False
