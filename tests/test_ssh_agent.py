"""Tests of the SSH agent protocol: key loading, identities and signatures."""

import base64
import hashlib
import logging
import struct
import uuid

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    encode_dss_signature,
)

from my_secure_passwords.core import ssh_agent
from my_secure_passwords.core.ssh_agent import (
    FAILURE,
    IDENTITIES_ANSWER,
    MAX_MESSAGE,
    REQUEST_IDENTITIES,
    SIGN_REQUEST,
    SIGN_RESPONSE,
    SSH_KIND,
    Agent,
    AgentKey,
    load_keys,
)
from my_secure_passwords.core.structures import DEFAULT_KIND
from my_secure_passwords.models.entities import Credential

CATEGORY = uuid.UUID("6f1c2a3e-0d4b-4c1a-9e7f-2b3c4d5e6f70")
DELETED = "2026-01-01T00:00:00Z"
PASSWORD = "ana-passphrase-7"

# (algorithm, how to make the private key)
KEY_TYPES = [
    ("ssh-ed25519", lambda: ed25519.Ed25519PrivateKey.generate()),
    (
        "ssh-rsa",
        lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
    ),
    ("ecdsa-sha2-nistp256", lambda: ec.generate_private_key(ec.SECP256R1())),
    ("ecdsa-sha2-nistp384", lambda: ec.generate_private_key(ec.SECP384R1())),
    ("ecdsa-sha2-nistp521", lambda: ec.generate_private_key(ec.SECP521R1())),
]
FORMATS = {
    "openssh": (
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
    ),
    "pkcs8": (
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
    ),
}


def _text(private, form: str, passphrase: str | None = None) -> str:
    """Write a private key the way a user would store it."""
    encoding, fmt = FORMATS[form]
    encryption = (
        serialization.BestAvailableEncryption(passphrase.encode())
        if passphrase
        else serialization.NoEncryption()
    )
    return private.private_bytes(encoding, fmt, encryption).decode()


def _credential(
    name: str,
    private_text: str = "",
    password: str = "",
    kind: str = SSH_KIND,
    deleted_at: str = "",
) -> Credential:
    fields = {"private_key": private_text} if private_text else {}
    return Credential(
        id=uuid.uuid4(),
        category_id=CATEGORY,
        name=name,
        icon="key-round",
        password=password,
        kind=kind,
        fields=fields,
        deleted_at=deleted_at,
    )


def _ssh_public_line(private) -> bytes:
    return private.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )


def _blob_of(private) -> bytes:
    """Return the wire blob of a public key, decoded from its text line."""
    encoded = _ssh_public_line(private).split()[1]
    return base64.b64decode(encoded)


def _key_for(private, name: str = "key", algorithm: str | None = None):
    """Build an AgentKey directly, as load_keys would."""
    if algorithm is None:
        algorithm = _ssh_public_line(private).split()[0].decode()
    return AgentKey(uuid.uuid4(), name, algorithm, _blob_of(private), private)


def _string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _read_string(data: bytes, at: int) -> tuple[bytes, int]:
    (size,) = struct.unpack_from(">I", data, at)
    start = at + 4
    return data[start : start + size], start + size


def _identities_request() -> bytes:
    return bytes([REQUEST_IDENTITIES])


def _sign_request(blob: bytes, data: bytes, flags: int = 0) -> bytes:
    return (
        bytes([SIGN_REQUEST])
        + _string(blob)
        + _string(data)
        + struct.pack(">I", flags)
    )


def _parse_identities(answer: bytes) -> list[tuple[bytes, bytes]]:
    assert answer[0] == IDENTITIES_ANSWER
    (count,) = struct.unpack_from(">I", answer, 1)
    at = 5
    found = []
    for _ in range(count):
        blob, at = _read_string(answer, at)
        comment, at = _read_string(answer, at)
        found.append((blob, comment))
    assert at == len(answer)
    return found


def _parse_signature(answer: bytes) -> tuple[bytes, bytes]:
    assert answer[0] == SIGN_RESPONSE
    signature, at = _read_string(answer, 1)
    assert at == len(answer)
    name, at = _read_string(signature, 0)
    raw, at = _read_string(signature, at)
    assert at == len(signature)
    return name, raw


def _mpints(raw: bytes) -> tuple[int, int]:
    first, at = _read_string(raw, 0)
    second, at = _read_string(raw, at)
    assert at == len(raw)
    return int.from_bytes(first, "big"), int.from_bytes(second, "big")


def _verify(private, data: bytes, name: bytes, raw: bytes) -> bool:
    """Check a signature with the public key, using the algorithm named."""
    public = private.public_key()
    try:
        if isinstance(private, ed25519.Ed25519PrivateKey):
            assert name == b"ssh-ed25519"
            public.verify(raw, data)
        elif isinstance(private, rsa.RSAPrivateKey):
            digest = {
                b"rsa-sha2-256": hashes.SHA256(),
                b"rsa-sha2-512": hashes.SHA512(),
            }[name]
            public.verify(raw, data, padding.PKCS1v15(), digest)
        else:
            r, s = _mpints(raw)
            hash_for = {
                b"ecdsa-sha2-nistp256": hashes.SHA256(),
                b"ecdsa-sha2-nistp384": hashes.SHA384(),
                b"ecdsa-sha2-nistp521": hashes.SHA512(),
            }[name]
            public.verify(encode_dss_signature(r, s), data, ec.ECDSA(hash_for))
    except InvalidSignature:
        return False
    return True


def _allow(key, peer: str = "") -> bool:
    return True


class _Asker:
    """Record the questions the agent asks, and give the answer set."""

    def __init__(self, answer: bool = True) -> None:
        self.answer = answer
        self.calls = []

    def __call__(self, key, peer):
        self.calls.append((key, peer))
        return self.answer


# Loading keys from the credentials


@pytest.mark.parametrize(("algorithm", "make"), KEY_TYPES)
@pytest.mark.parametrize("form", ["openssh", "pkcs8"])
def test_loads_each_key_type_without_passphrase(algorithm, make, form):
    private = make()
    credential = _credential("Work", _text(private, form))

    result = load_keys([credential])

    assert result.skipped == []
    assert len(result.keys) == 1
    key = result.keys[0]
    assert key.algorithm == algorithm
    assert key.blob == _blob_of(private)
    assert key.name == "Work"
    assert key.credential_id == credential.id


@pytest.mark.parametrize(("algorithm", "make"), KEY_TYPES)
@pytest.mark.parametrize("form", ["openssh", "pkcs8"])
def test_loads_each_key_type_with_the_password_as_passphrase(
    algorithm, make, form
):
    private = make()
    credential = _credential(
        "Locked", _text(private, form, PASSWORD), password=PASSWORD
    )

    result = load_keys([credential])

    assert result.skipped == []
    assert [key.algorithm for key in result.keys] == [algorithm]
    assert result.keys[0].blob == _blob_of(private)


def test_load_ignores_credentials_of_other_structures():
    private = ed25519.Ed25519PrivateKey.generate()
    other = _credential("Site", _text(private, "openssh"), kind=DEFAULT_KIND)

    result = load_keys([other])

    assert result.keys == []
    assert result.skipped == []


def test_load_ignores_keys_in_the_trash():
    private = ed25519.Ed25519PrivateKey.generate()
    trashed = _credential(
        "Old key", _text(private, "openssh"), deleted_at=DELETED
    )

    result = load_keys([trashed])

    assert result.keys == []
    assert result.skipped == []


def test_load_ignores_a_credential_without_key():
    empty = _credential("No key")

    result = load_keys([empty])

    assert result.keys == []
    assert result.skipped == []


def test_load_reports_an_unreadable_key_by_name():
    broken = _credential("Broken key", "this is not a key")

    result = load_keys([broken])

    assert result.keys == []
    assert result.skipped == ["Broken key"]


def test_load_reports_a_key_with_the_wrong_passphrase_by_name():
    private = ed25519.Ed25519PrivateKey.generate()
    locked = _credential(
        "Wrong passphrase",
        _text(private, "openssh", PASSWORD),
        password="not-the-password",
    )

    result = load_keys([locked])

    assert result.keys == []
    assert result.skipped == ["Wrong passphrase"]


def test_load_reports_a_locked_key_without_passphrase_by_name():
    private = ed25519.Ed25519PrivateKey.generate()
    locked = _credential(
        "Needs passphrase", _text(private, "openssh", PASSWORD)
    )

    result = load_keys([locked])

    assert result.keys == []
    assert result.skipped == ["Needs passphrase"]


def test_load_does_not_duplicate_the_same_key():
    private = ed25519.Ed25519PrivateKey.generate()
    text = _text(private, "openssh")

    result = load_keys([_credential("First", text), _credential("Copy", text)])

    assert len(result.keys) == 1
    assert result.keys[0].name == "First"


def test_load_keeps_different_keys_of_the_same_structure():
    first = ed25519.Ed25519PrivateKey.generate()
    second = ec.generate_private_key(ec.SECP256R1())

    result = load_keys(
        [
            _credential("One", _text(first, "openssh")),
            _credential("Two", _text(second, "pkcs8")),
        ]
    )

    assert sorted(key.name for key in result.keys) == ["One", "Two"]


def test_fingerprint_matches_the_sha256_of_the_public_line():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    result = load_keys([_credential("Rsa", _text(private, "pkcs8"))])

    line = _ssh_public_line(private).decode()
    digest = hashlib.sha256(base64.b64decode(line.split()[1])).digest()
    expected = "SHA256:" + base64.b64encode(digest).decode().rstrip("=")

    assert result.keys[0].fingerprint == expected
    assert result.keys[0].fingerprint.startswith("SHA256:")
    assert "=" not in result.keys[0].fingerprint


# The AgentKey object


def test_repr_of_a_key_shows_no_blob_and_no_private_part():
    private = ed25519.Ed25519PrivateKey.generate()
    key = _key_for(private, "Visible name")
    text = repr(key)

    assert "Visible name" in text
    assert base64.b64encode(key.blob).decode()[:20] not in text
    assert repr(key.blob)[:30] not in text
    assert "PRIVATE" not in text.upper()
    assert "Ed25519PrivateKey" not in text


def test_logs_never_contain_the_private_key_text(caplog):
    private = ed25519.Ed25519PrivateKey.generate()
    text = _text(private, "openssh")
    body = text.strip().splitlines()[1]
    caplog.set_level(logging.DEBUG)

    result = load_keys([_credential("Logged", text)])
    agent = Agent(result.keys, _allow)
    agent.handle(_identities_request())
    agent.handle(_sign_request(result.keys[0].blob, b"data"), "ssh")

    assert body not in caplog.text
    assert "PRIVATE KEY" not in caplog.text


# Agent: identities


def test_identities_lists_the_blob_and_the_name_of_each_key():
    first = ed25519.Ed25519PrivateKey.generate()
    second = ec.generate_private_key(ec.SECP384R1())
    agent = Agent(
        [_key_for(first, "First"), _key_for(second, "Second")], _allow
    )

    answer = agent.handle(_identities_request())

    assert _parse_identities(answer) == [
        (_blob_of(first), b"First"),
        (_blob_of(second), b"Second"),
    ]


def test_identities_of_an_empty_agent_is_an_empty_list():
    answer = Agent([], _allow).handle(_identities_request())

    assert answer == bytes([IDENTITIES_ANSWER]) + struct.pack(">I", 0)


def test_identities_with_extra_bytes_is_a_failure():
    agent = Agent([_key_for(ed25519.Ed25519PrivateKey.generate())], _allow)

    assert agent.handle(_identities_request() + b"\x00") == bytes([FAILURE])


# Agent: signatures


def test_ed25519_signature_verifies_with_the_public_key():
    private = ed25519.Ed25519PrivateKey.generate()
    agent = Agent([_key_for(private)], _allow)
    data = b"session-data-to-sign"

    answer = agent.handle(_sign_request(_blob_of(private), data))

    name, raw = _parse_signature(answer)
    assert name == b"ssh-ed25519"
    assert _verify(private, data, name, raw)


@pytest.mark.parametrize(
    ("flags", "name"),
    [(2, b"rsa-sha2-256"), (4, b"rsa-sha2-512")],
)
def test_rsa_signature_with_sha2_flags_verifies(flags, name):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    agent = Agent([_key_for(private)], _allow)
    data = b"rsa-data"

    answer = agent.handle(_sign_request(_blob_of(private), data, flags))

    got_name, raw = _parse_signature(answer)
    assert got_name == name
    assert _verify(private, data, got_name, raw)


def test_rsa_signature_without_sha2_flags_is_refused():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    asker = _Asker()
    agent = Agent([_key_for(private)], asker)

    answer = agent.handle(_sign_request(_blob_of(private), b"data", 0))

    assert answer == bytes([FAILURE])
    assert asker.calls == []


@pytest.mark.parametrize(
    ("algorithm", "make"),
    [kind for kind in KEY_TYPES if kind[0].startswith("ecdsa")],
)
def test_ecdsa_signature_carries_r_and_s_as_mpints(algorithm, make):
    private = make()
    agent = Agent([_key_for(private)], _allow)
    data = b"ecdsa-data"

    answer = agent.handle(_sign_request(_blob_of(private), data))

    name, raw = _parse_signature(answer)
    assert name == algorithm.encode()
    assert _verify(private, data, name, raw)


def test_unknown_key_is_a_failure():
    known = ed25519.Ed25519PrivateKey.generate()
    stranger = ed25519.Ed25519PrivateKey.generate()
    asker = _Asker()
    agent = Agent([_key_for(known)], asker)

    answer = agent.handle(_sign_request(_blob_of(stranger), b"data"))

    assert answer == bytes([FAILURE])
    assert asker.calls == []


def test_denied_signature_is_a_failure_and_signs_nothing():
    private = ed25519.Ed25519PrivateKey.generate()
    key = _key_for(private, "Denied key")
    asker = _Asker(answer=False)
    agent = Agent([key], asker)

    answer = agent.handle(_sign_request(key.blob, b"data"), "git.exe")

    assert answer == bytes([FAILURE])
    assert len(asker.calls) == 1


def test_confirm_receives_the_key_and_the_peer():
    private = ed25519.Ed25519PrivateKey.generate()
    key = _key_for(private, "Asked")
    asker = _Asker(answer=True)
    agent = Agent([key], asker)

    agent.handle(_sign_request(key.blob, b"data"), "ssh.exe")

    ((asked_key, peer),) = asker.calls
    assert asked_key is key
    assert peer == "ssh.exe"


def test_confirm_is_asked_for_every_signature():
    private = ed25519.Ed25519PrivateKey.generate()
    key = _key_for(private)
    asker = _Asker(answer=True)
    agent = Agent([key], asker)

    agent.handle(_sign_request(key.blob, b"one"))
    agent.handle(_sign_request(key.blob, b"two"))

    assert len(asker.calls) == 2


@pytest.mark.parametrize(
    "message",
    [
        b"",
        bytes([SIGN_REQUEST]),
        bytes([SIGN_REQUEST]) + struct.pack(">I", 500) + b"short",
        bytes([SIGN_REQUEST]) + _string(b"blob") + b"\x00\x00",
        bytes([REQUEST_IDENTITIES]) + b"\x00",
        bytes([17]),
        bytes([18]),
        bytes([19]),
        bytes([25]),
        bytes([255, 0, 0]),
    ],
    ids=[
        "empty",
        "sign-without-fields",
        "sign-cut-short",
        "sign-without-flags",
        "identities-with-extra-bytes",
        "add-identity-17",
        "remove-identity-18",
        "remove-all-19",
        "lock-25",
        "unknown-type",
    ],
)
def test_malformed_or_unsupported_messages_are_failures(message):
    private = ed25519.Ed25519PrivateKey.generate()
    asker = _Asker()
    agent = Agent([_key_for(private)], asker)

    assert agent.handle(message) == bytes([FAILURE])
    assert asker.calls == []


def test_sign_request_with_trailing_bytes_is_a_failure():
    private = ed25519.Ed25519PrivateKey.generate()
    key = _key_for(private)
    asker = _Asker()
    agent = Agent([key], asker)
    message = _sign_request(key.blob, b"data", 0) + b"\x00"

    assert agent.handle(message) == bytes([FAILURE])
    assert asker.calls == []


def test_a_peer_is_optional_and_defaults_to_empty():
    private = ed25519.Ed25519PrivateKey.generate()
    key = _key_for(private)
    asker = _Asker()
    agent = Agent([key], asker)

    agent.handle(_sign_request(key.blob, b"data"))

    assert asker.calls[0][1] == ""


def test_oversized_message_limit_is_a_protocol_constant():
    assert MAX_MESSAGE == 256 * 1024


# Agent: keys in use


def test_clear_forgets_every_key():
    private = ed25519.Ed25519PrivateKey.generate()
    agent = Agent([_key_for(private)], _allow)

    agent.clear()

    assert agent.keys == []
    assert _parse_identities(agent.handle(_identities_request())) == []


def test_replace_uses_the_new_set_of_keys():
    old = ed25519.Ed25519PrivateKey.generate()
    new = ed25519.Ed25519PrivateKey.generate()
    agent = Agent([_key_for(old, "Old")], _allow)

    agent.replace([_key_for(new, "New")])

    assert _parse_identities(agent.handle(_identities_request())) == [
        (_blob_of(new), b"New")
    ]
    assert agent.handle(_sign_request(_blob_of(old), b"x")) == bytes([FAILURE])


def test_keys_property_is_a_copy():
    private = ed25519.Ed25519PrivateKey.generate()
    agent = Agent([_key_for(private)], _allow)

    agent.keys.clear()

    assert len(agent.keys) == 1


def test_ssh_kind_is_the_ssh_keys_structure():
    assert SSH_KIND == "ssh_key"
    assert ssh_agent.PRIVATE_KEY_FIELD == "private_key"
