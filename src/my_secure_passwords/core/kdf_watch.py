"""Notice when a remote vault asks for a costlier key derivation.

A server that raises the Argon2id cost can make the app use a lot of memory
or time, or just have been changed. The app remembers the parameters of
the last successful opening and asks before accepting larger ones.
"""

from my_secure_passwords.core.vault_format import VaultHeader


def encode(header: VaultHeader) -> str:
    """Return the cost parameters of a header as ``memory,time,threads``."""
    kdf = header.kdf
    return f"{kdf.memory_kib},{kdf.time_cost},{kdf.parallelism}"


def increased(previous: str | None, header: VaultHeader) -> bool:
    """Tell whether the header asks for more than the remembered cost.

    Without a remembered value (a first connection) nothing is increased.
    """
    if not previous:
        return False
    try:
        old = tuple(int(part) for part in previous.split(","))
    except ValueError:
        return False
    if len(old) != 3:
        return False
    kdf = header.kdf
    new = (kdf.memory_kib, kdf.time_cost, kdf.parallelism)
    return any(now > before for now, before in zip(new, old, strict=True))
