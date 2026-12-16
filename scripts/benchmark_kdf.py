"""Time the default Argon2id parameters on this machine.

Run from the project root: ``python scripts/benchmark_kdf.py``.
"""

import time

from my_secure_passwords.core.crypto import derive_kek, new_kdf_params

ROUNDS = 5


def main() -> None:
    """Print the average derivation time."""
    params = new_kdf_params()
    start = time.perf_counter()
    for _ in range(ROUNDS):
        derive_kek("benchmark password", params)
    elapsed = (time.perf_counter() - start) / ROUNDS
    print(
        f"m={params.memory_kib} KiB t={params.time_cost} "
        f"p={params.parallelism}: {elapsed:.3f} s"
    )


if __name__ == "__main__":
    main()
