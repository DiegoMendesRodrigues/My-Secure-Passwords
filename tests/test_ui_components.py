"""Tests of the reusable widgets: strength bar and icon picker."""

import pytest
from PySide6.QtCore import Qt

from my_secure_passwords.core.strength import MAX_SCORE, password_score
from my_secure_passwords.ui.components.icon_picker import IconPicker
from my_secure_passwords.ui.components.strength_bar import (
    StrengthBar,
    score_color,
)
from my_secure_passwords.ui.icons import (
    DEFAULT_CREDENTIAL_ICON,
    ICON_NAMES,
)

STRONG = "x7#Qp!2vLm$9Rt&Wz4Nb^Kd"


def test_score_color_goes_from_red_to_green():
    assert score_color(0).hue() == 0
    assert score_color(MAX_SCORE).hue() == 120


def test_score_color_hue_grows_with_the_score():
    hues = [score_color(score).hue() for score in range(MAX_SCORE + 1)]
    assert hues == sorted(hues)
    assert len(set(hues)) == len(hues)


def test_score_color_is_red_at_zero_and_green_at_maximum():
    red = score_color(0)
    green = score_color(MAX_SCORE)
    assert red.red() > red.green()
    assert green.green() > green.red()


def test_empty_bar_shows_zero(qtbot):
    bar = StrengthBar()
    qtbot.addWidget(bar)
    assert bar.score == 0
    assert bar._label.text() == f"0/{MAX_SCORE}"


def test_bar_shows_the_score_of_the_password(qtbot):
    bar = StrengthBar()
    qtbot.addWidget(bar)
    bar.set_password(STRONG)
    expected = password_score(STRONG)
    assert bar.score == expected
    assert bar._bar.value() == expected
    assert bar._label.text() == f"{expected}/{MAX_SCORE}"


def test_weak_password_scores_low(qtbot):
    bar = StrengthBar()
    qtbot.addWidget(bar)
    bar.set_password("password")
    assert bar.score <= 2


def test_bar_chunk_color_follows_the_score(qtbot):
    bar = StrengthBar()
    qtbot.addWidget(bar)
    bar.set_password("")
    weak_style = bar._bar.styleSheet()
    assert score_color(0).name() in weak_style
    bar.set_password(STRONG)
    strong_style = bar._bar.styleSheet()
    assert score_color(bar.score).name() in strong_style
    assert weak_style != strong_style


def test_icon_picker_lists_every_icon_in_order(qtbot):
    picker = IconPicker(DEFAULT_CREDENTIAL_ICON)
    qtbot.addWidget(picker)
    names = [
        picker.item(row).data(Qt.ItemDataRole.UserRole)
        for row in range(picker.count())
    ]
    assert names == list(ICON_NAMES)


def test_icon_picker_selects_the_given_icon(qtbot):
    picker = IconPicker("shield")
    qtbot.addWidget(picker)
    assert picker.selected_icon() == "shield"


@pytest.mark.parametrize("name", ["not-an-icon", ""])
def test_icon_picker_selects_the_first_icon_when_unknown(qtbot, name):
    picker = IconPicker(name)
    qtbot.addWidget(picker)
    assert picker.selected_icon() == ICON_NAMES[0]


def test_icon_picker_selection_can_change(qtbot):
    picker = IconPicker(ICON_NAMES[0])
    qtbot.addWidget(picker)
    picker.select(ICON_NAMES[-1])
    assert picker.selected_icon() == ICON_NAMES[-1]


def test_icon_picker_items_have_name_tooltips(qtbot):
    picker = IconPicker(ICON_NAMES[0])
    qtbot.addWidget(picker)
    for row, name in enumerate(ICON_NAMES):
        assert picker.item(row).toolTip() == name
