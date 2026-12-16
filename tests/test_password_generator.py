"""Tests for the random password generator."""

import itertools
import random
import unicodedata

import pytest

from my_secure_passwords.core import password_generator as pg
from my_secure_passwords.core.errors import ValidationError
from my_secure_passwords.core.password_generator import (
    ASCII_LOWERCASE,
    ASCII_UPPERCASE,
    DIGITS,
    LATIN,
    SYMBOLS,
    GeneratorOptions,
    generate_password,
)

FLAGS = ("uppercase", "lowercase", "digits", "symbols", "latin")
CLASS_BY_FLAG = {
    "uppercase": ASCII_UPPERCASE,
    "lowercase": ASCII_LOWERCASE,
    "digits": DIGITS,
    "symbols": SYMBOLS,
    "latin": LATIN,
}


def _options_for(combo, length=16):
    """Build options with exactly the flags in ``combo`` enabled."""
    values = {flag: flag in combo for flag in FLAGS}
    return GeneratorOptions(length=length, **values)


def _all_combinations():
    """Yield every non-empty subset of the character class flags."""
    for size in range(1, len(FLAGS) + 1):
        yield from itertools.combinations(FLAGS, size)


# Length limits


def test_length_limits_are_eight_and_thirty_two():
    assert pg.MIN_LENGTH == 8
    assert pg.MAX_LENGTH == 32


@pytest.mark.parametrize("length", [7, 33, 0, -1])
def test_length_outside_range_is_rejected(length):
    with pytest.raises(ValidationError):
        GeneratorOptions(length=length)


@pytest.mark.parametrize("length", [8, 32])
def test_length_at_limits_is_accepted(length):
    options = GeneratorOptions(length=length)
    assert len(generate_password(options)) == length


@pytest.mark.parametrize("length", [7.5, "16", None, True])
def test_non_integer_length_is_rejected(length):
    with pytest.raises(ValidationError):
        GeneratorOptions(length=length)


def test_non_boolean_flag_is_rejected():
    with pytest.raises(ValidationError):
        GeneratorOptions(uppercase="yes")


def test_no_character_class_is_rejected():
    with pytest.raises(ValidationError):
        GeneratorOptions(
            uppercase=False,
            lowercase=False,
            digits=False,
            symbols=False,
            latin=False,
        )


def test_default_options_match_the_specification():
    options = GeneratorOptions()
    assert options.length == 16
    assert options.uppercase is True
    assert options.lowercase is True
    assert options.digits is True
    assert options.symbols is True
    assert options.latin is False


def test_options_are_frozen():
    options = GeneratorOptions()
    with pytest.raises(AttributeError):
        options.length = 20


# Character classes


@pytest.mark.parametrize("combo", list(_all_combinations()))
def test_every_class_combination_uses_only_enabled_classes(combo):
    options = _options_for(combo, length=32)
    allowed = set("".join(CLASS_BY_FLAG[flag] for flag in combo))

    for _ in range(20):
        password = generate_password(options)
        assert len(password) == 32
        assert set(password) <= allowed


@pytest.mark.parametrize("combo", list(_all_combinations()))
def test_every_enabled_class_appears_at_least_once(combo):
    options = _options_for(combo, length=8)

    for _ in range(20):
        password = generate_password(options)
        for flag in combo:
            chars = CLASS_BY_FLAG[flag]
            assert any(char in chars for char in password), flag


def test_latin_is_off_by_default_and_default_output_is_ascii():
    assert GeneratorOptions().latin is False
    for _ in range(100):
        password = generate_password()
        assert password.isascii()


def test_latin_only_uses_accented_letters():
    options = GeneratorOptions(
        length=8,
        uppercase=False,
        lowercase=False,
        digits=False,
        symbols=False,
        latin=True,
    )
    for _ in range(20):
        password = generate_password(options)
        assert set(password) <= set(LATIN)
        assert not password.isascii()


# Latin set and normalization


def test_latin_is_nfc_and_contains_only_single_code_points():
    assert unicodedata.normalize("NFC", LATIN) == LATIN
    for char in LATIN:
        assert unicodedata.normalize("NFC", char) == char
        assert unicodedata.combining(char) == 0


def test_latin_contains_both_cases_of_accented_letters():
    assert len(LATIN) == 48
    assert set("áàâãäéèêëíìîïóòôõöúùûüçñ") <= set(LATIN)
    assert set("ÁÀÂÃÄÉÈÊËÍÌÎÏÓÒÔÕÖÚÙÛÜÇÑ") <= set(LATIN)


def test_latin_passwords_are_nfc_and_have_requested_length():
    options = GeneratorOptions(
        length=24,
        uppercase=False,
        lowercase=True,
        digits=False,
        symbols=False,
        latin=True,
    )
    for _ in range(20):
        password = generate_password(options)
        assert len(password) == 24
        assert unicodedata.normalize("NFC", password) == password


# Randomness source


def test_random_module_is_not_used(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("the random module must not be used")

    for name in ("random", "choice", "randrange", "randint", "shuffle"):
        monkeypatch.setattr(random, name, forbidden)

    password = generate_password(GeneratorOptions(length=16))
    assert len(password) == 16


def test_seeding_random_does_not_make_passwords_repeat():
    random.seed(1234)
    first = generate_password()
    random.seed(1234)
    second = generate_password()
    assert first != second


def test_generated_passwords_are_distinct():
    passwords = {generate_password() for _ in range(200)}
    assert len(passwords) == 200


# Excluded characters

FORBIDDEN = frozenset("'\"`´^~¨,. ")
SAMPLES = 300


def test_forbidden_characters_are_not_symbols():
    assert FORBIDDEN.isdisjoint(SYMBOLS)
    assert " " not in SYMBOLS


@pytest.mark.parametrize("combo", list(_all_combinations()))
def test_no_combination_generates_forbidden_characters(combo):
    options = _options_for(combo, length=32)
    for _ in range(SAMPLES):
        found = FORBIDDEN & set(generate_password(options))
        assert found == set(), combo


@pytest.mark.parametrize("length", [pg.MIN_LENGTH, pg.MAX_LENGTH])
def test_symbols_only_passwords_never_contain_forbidden_characters(length):
    options = GeneratorOptions(
        length=length,
        uppercase=False,
        lowercase=False,
        digits=False,
        symbols=True,
        latin=False,
    )
    for _ in range(SAMPLES * 4):
        found = FORBIDDEN & set(generate_password(options))
        assert found == set()


def test_passwords_never_contain_whitespace():
    for _ in range(SAMPLES):
        password = generate_password(
            GeneratorOptions(length=pg.MAX_LENGTH, latin=True)
        )
        assert not any(char.isspace() for char in password)
