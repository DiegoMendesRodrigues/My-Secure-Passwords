"""Random password generation backed by the :mod:`secrets` module.

Every random choice comes from the operating system CSPRNG through
:mod:`secrets`; the :mod:`random` module is never used. Each enabled
character class is guaranteed to appear at least once in the result.
"""

import secrets
import string
import unicodedata
from dataclasses import dataclass

from my_secure_passwords.core.errors import ValidationError

MIN_LENGTH = 8
MAX_LENGTH = 32

ASCII_UPPERCASE = string.ascii_uppercase
ASCII_LOWERCASE = string.ascii_lowercase
DIGITS = string.digits
# Quotes, accent marks, comma and period are never used on their own,
# and passwords have no spaces.
EXCLUDED_CHARACTERS = "'\"`´^~¨,. "
SYMBOLS = "".join(
    c for c in string.punctuation if c not in EXCLUDED_CHARACTERS
)

# Accented Latin letters, both cases, in precomposed (NFC) form so that
# every character is a single code point.
LATIN = unicodedata.normalize(
    "NFC",
    "ÁÀÂÃÄÉÈÊËÍÌÎÏÓÒÔÕÖÚÙÛÜÇÑáàâãäéèêëíìîïóòôõöúùûüçñ",
)


@dataclass(frozen=True)
class GeneratorOptions:
    """Settings that control which characters a password may contain.

    Attributes:
        length: Number of characters, between ``MIN_LENGTH`` and
            ``MAX_LENGTH`` inclusive.
        uppercase: Include ASCII uppercase letters.
        lowercase: Include ASCII lowercase letters.
        digits: Include digits.
        symbols: Include ASCII punctuation.
        latin: Include accented Latin letters.

    Raises:
        ValidationError: If the length is out of range, a flag is not a
            boolean, or no character class is enabled.
    """

    length: int = 16
    uppercase: bool = True
    lowercase: bool = True
    digits: bool = True
    symbols: bool = True
    latin: bool = False

    def __post_init__(self) -> None:
        """Validate the options once they are constructed."""
        if isinstance(self.length, bool) or not isinstance(self.length, int):
            raise ValidationError("Password length must be an integer.")
        if not MIN_LENGTH <= self.length <= MAX_LENGTH:
            raise ValidationError(
                f"Password length must be between {MIN_LENGTH} "
                f"and {MAX_LENGTH}."
            )
        for flag in ("uppercase", "lowercase", "digits", "symbols", "latin"):
            if not isinstance(getattr(self, flag), bool):
                raise ValidationError(f"Option '{flag}' must be a boolean.")
        if not self.selected_classes():
            raise ValidationError("At least one character class is required.")

    def selected_classes(self) -> tuple[str, ...]:
        """Return the enabled character classes in a fixed order."""
        enabled = (
            (self.uppercase, ASCII_UPPERCASE),
            (self.lowercase, ASCII_LOWERCASE),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
            (self.latin, LATIN),
        )
        return tuple(chars for flag, chars in enabled if flag)


def generate_password(options: GeneratorOptions = GeneratorOptions()) -> str:  # noqa: B008
    """Generate a random password that follows ``options``.

    One character is drawn from each enabled class so that every class is
    represented. The remaining positions are drawn from the union of the
    enabled classes, and the whole sequence is then shuffled with
    :class:`secrets.SystemRandom`.

    Args:
        options: The generator settings. Defaults to a 16 character
            password with uppercase, lowercase, digits and symbols.

    Returns:
        The generated password. Its length is counted in code points.
    """
    classes = options.selected_classes()
    pool = "".join(classes)
    chars = [secrets.choice(chars_class) for chars_class in classes]
    remaining = options.length - len(classes)
    chars.extend(secrets.choice(pool) for _ in range(remaining))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)
