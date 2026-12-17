"""Tests of the memory of the key derivation cost of a remote vault."""

import dataclasses

import pytest

from my_secure_passwords.core import kdf_watch
from my_secure_passwords.core.vault_format import VaultHeader

# The largest cost that a header may carry, so a test can always go up.
HIGHEST = (524288, 20, 16)


def header_with_cost(
    header: VaultHeader, memory: int, time: int, parallelism: int
) -> VaultHeader:
    """Return the header with the given Argon2id cost."""
    kdf = dataclasses.replace(
        header.kdf,
        memory_kib=memory,
        time_cost=time,
        parallelism=parallelism,
    )
    return dataclasses.replace(header, kdf=kdf)


def test_encode_writes_memory_time_and_threads(header: VaultHeader):
    fixed = header_with_cost(header, 65536, 3, 4)
    assert kdf_watch.encode(fixed) == "65536,3,4"


def test_encode_follows_the_header_it_is_given(header: VaultHeader):
    fixed = header_with_cost(header, 131072, 5, 2)
    assert kdf_watch.encode(fixed) == "131072,5,2"


def test_same_cost_is_not_an_increase(header: VaultHeader):
    fixed = header_with_cost(header, 65536, 3, 4)
    assert kdf_watch.increased("65536,3,4", fixed) is False


@pytest.mark.parametrize(
    "previous",
    ["32768,3,4", "65536,2,4", "65536,3,2"],
    ids=["memory", "time", "threads"],
)
def test_a_higher_value_in_any_part_is_an_increase(
    header: VaultHeader, previous: str
):
    fixed = header_with_cost(header, 65536, 3, 4)
    assert kdf_watch.increased(previous, fixed) is True


@pytest.mark.parametrize(
    "previous",
    ["131072,3,4", "65536,9,4", "65536,3,8", "131072,9,8"],
    ids=["memory", "time", "threads", "all"],
)
def test_a_lower_cost_is_not_an_increase(header: VaultHeader, previous: str):
    fixed = header_with_cost(header, 65536, 3, 4)
    assert kdf_watch.increased(previous, fixed) is False


def test_a_higher_value_in_one_part_counts_even_if_another_is_lower(
    header: VaultHeader,
):
    fixed = header_with_cost(header, 65536, 3, 4)
    assert kdf_watch.increased("131072,2,4", fixed) is True


@pytest.mark.parametrize("previous", [None, ""])
def test_first_connection_has_nothing_to_compare(
    header: VaultHeader, previous: str | None
):
    fixed = header_with_cost(header, *HIGHEST)
    assert kdf_watch.increased(previous, fixed) is False


@pytest.mark.parametrize(
    "previous",
    ["abc", "65536,3", "65536,3,4,5", "65536;3;4", "x,y,z", "65536,,4"],
)
def test_a_corrupted_remembered_value_is_not_an_increase(
    header: VaultHeader, previous: str
):
    fixed = header_with_cost(header, *HIGHEST)
    assert kdf_watch.increased(previous, fixed) is False
