"""Password strength estimation with zxcvbn, mapped to a 0-10 score.

The score is ``floor(guesses_log10 / 2)``, clamped to ``[0, MAX_SCORE]``,
where ``guesses_log10`` is the base-10 logarithm of the number of guesses
zxcvbn expects an attacker to need. Random passwords from the generator
give these approximate scores:

* 8 random characters: about 4.
* 16 random characters: about 8.
* 20 random characters: 9 or 10.
* 24 or more random characters: 10 (the maximum).

The estimate is only as good as zxcvbn's model. Dictionary words,
keyboard patterns and dates are recognised and score low. Common
Portuguese and Spanish words are added to its English dictionaries.
"""

import math
import unicodedata
from collections.abc import Iterable

from zxcvbn import zxcvbn
from zxcvbn.matching import add_frequency_lists

from my_secure_passwords.core.common_words import common_words

MAX_SCORE = 10

# zxcvbn 4.5 refuses passwords longer than 72 characters.
_MAX_ZXCVBN_LENGTH = 72

# zxcvbn keeps its dictionaries in module state, so this runs once.
add_frequency_lists({"portuguese_spanish": common_words()})


def password_score(password: str, user_inputs: Iterable[str] = ()) -> int:
    """Return a strength score from 0 (weakest) to ``MAX_SCORE``.

    Args:
        password: The password to evaluate. Only its first 72 characters
            are analysed, because zxcvbn 4.5 rejects longer input.
        user_inputs: Personal words to penalise, such as the user's name
            or the site name. Empty entries are ignored.

    Returns:
        ``0`` for an empty password. Otherwise
        ``min(MAX_SCORE, max(0, floor(guesses_log10 / 2)))``.
    """
    if not password:
        return 0
    inputs = [item for item in user_inputs if item]
    # The word list is precomposed, so compose the password the same way.
    password = unicodedata.normalize("NFC", password)
    result = zxcvbn(password[:_MAX_ZXCVBN_LENGTH], user_inputs=inputs)
    guesses_log10 = result["guesses_log10"]
    score = math.floor(guesses_log10 / 2)
    return min(MAX_SCORE, max(0, score))
