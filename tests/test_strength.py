"""Tests for the zxcvbn based password strength score."""

import unicodedata
from decimal import Decimal

import pytest

from my_secure_passwords.core import strength
from my_secure_passwords.core.password_generator import (
    GeneratorOptions,
    generate_password,
)
from my_secure_passwords.core.strength import MAX_SCORE, password_score


def _random_scores(length, count=20):
    """Return the scores of ``count`` generated passwords of ``length``."""
    options = GeneratorOptions(length=length)
    return [password_score(generate_password(options)) for _ in range(count)]


def test_max_score_is_ten():
    assert MAX_SCORE == 10


def test_empty_password_scores_zero():
    assert password_score("") == 0


@pytest.mark.parametrize("password", ["password", "123456", "qwerty"])
def test_common_passwords_score_low(password):
    assert password_score(password) <= 2


def test_strong_passphrase_scores_high():
    assert password_score("correct horse battery staple") >= 9


def test_eight_random_characters_score_about_four():
    scores = _random_scores(8)
    assert all(3 <= score <= 5 for score in scores)


def test_sixteen_random_characters_score_about_eight():
    scores = _random_scores(16)
    assert all(7 <= score <= 10 for score in scores)


def test_twenty_random_characters_score_nine_or_ten():
    # zxcvbn's guess estimate for 20 random characters is a little under
    # 20 in some samples (observed 19.08 to 20.0), so the score is 9 or 10.
    assert all(score >= 9 for score in _random_scores(20))


def test_thirty_two_random_characters_score_ten():
    assert all(score == 10 for score in _random_scores(32))


def test_scores_stay_within_zero_and_max_score():
    samples = [
        "",
        "a",
        "password",
        "Tr0ub4dor&3",
        "çãoÁÉÍ-ñandú 2024",
        "x" * 200,
        "ab" * 40 + "Z",
        generate_password(GeneratorOptions(length=32, latin=True)),
    ]
    for password in samples:
        score = password_score(password)
        assert isinstance(score, int)
        assert 0 <= score <= MAX_SCORE


def test_text_longer_than_72_characters_does_not_fail():
    long_text = "Lorem ipsum dolor sit amet 0123 " * 10
    score = password_score(long_text)
    assert 0 <= score <= MAX_SCORE


def test_only_first_72_characters_are_scored():
    prefix = generate_password(GeneratorOptions(length=32))
    long_password = prefix + "x" * 100
    assert password_score(long_password) == password_score(prefix + "x" * 40)
    assert password_score(long_password) == password_score(long_password[:72])


def test_user_inputs_reduce_the_score():
    password = "Zyxorbel-Quamtok-7392"
    without = password_score(password)
    with_inputs = password_score(password, ["Zyxorbel", "Quamtok"])
    assert with_inputs < without


def test_empty_user_inputs_are_ignored():
    password = "Zyxorbel-Quamtok-7392"
    assert password_score(password, ["", ""]) == password_score(password)
    assert password_score(password, ["", "Zyxorbel"]) == password_score(
        password, ["Zyxorbel"]
    )


def test_user_inputs_accepts_any_iterable():
    password = "Zyxorbel-Quamtok-7392"
    assert password_score(password, (w for w in ["Zyxorbel"])) == (
        password_score(password, ["Zyxorbel"])
    )


@pytest.mark.parametrize("guesses", [Decimal("12.7"), 12.7])
def test_guesses_log10_as_decimal_or_float(monkeypatch, guesses):
    def fake_zxcvbn(password, user_inputs=None):
        return {"guesses_log10": guesses}

    monkeypatch.setattr(strength, "zxcvbn", fake_zxcvbn)
    assert password_score("anything") == 6


@pytest.mark.parametrize(
    ("guesses", "expected"),
    [(-3, 0), (0, 0), (9.99, 4), (20, 10), (Decimal("50"), 10)],
)
def test_score_is_clamped_to_range(monkeypatch, guesses, expected):
    def fake_zxcvbn(password, user_inputs=None):
        return {"guesses_log10": guesses}

    monkeypatch.setattr(strength, "zxcvbn", fake_zxcvbn)
    assert password_score("anything") == expected


@pytest.mark.parametrize(
    "password",
    [
        "Senha@123",
        "senha2026",
        "Contraseña123",
        "contrasena!",
        "Flamengo@10",
        "Teamo1234",
        "M@ria2000",
        "coração123",
    ],
)
def test_common_portuguese_and_spanish_passwords_score_low(password):
    """Local words are not mistaken for random text."""
    assert password_score(password) <= 3


def test_decomposed_accents_are_recognised():
    """NFD input matches the precomposed word list."""
    decomposed = unicodedata.normalize("NFD", "Contraseña123")

    assert password_score(decomposed) == password_score("Contraseña123")
