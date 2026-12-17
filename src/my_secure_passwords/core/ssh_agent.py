"""The protocol of the SSH agent, with the keys of the open vault.

The agent speaks the smallest useful part of the ssh-agent protocol
(draft-miller-ssh-agent): it lists the keys and signs. It never accepts
keys from a client, never forwards anything and answers every other
request with ``FAILURE``.

The keys come from the credentials of the "SSH keys" structure. They are
read once and kept only in memory, as ``cryptography`` key objects, until
``Agent.clear`` is called. Nothing here writes a key, a signature or the
data signed to a file or a log. Every signature is approved through the
``confirm`` callback first.

This module has no GUI and no network.
"""

import base64
import hashlib
import struct
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
)

from my_secure_passwords.models.entities import Credential

# Message numbers of the protocol.
FAILURE = 5
SUCCESS = 6
REQUEST_IDENTITIES = 11
IDENTITIES_ANSWER = 12
SIGN_REQUEST = 13
SIGN_RESPONSE = 14

# Flags of a sign request.
FLAG_RSA_SHA2_256 = 2
FLAG_RSA_SHA2_512 = 4

# The biggest message accepted from a client.
MAX_MESSAGE = 256 * 1024
# The structure whose credentials hold the keys.
SSH_KIND = "ssh_key"
PRIVATE_KEY_FIELD = "private_key"

# Asks whether a key may sign: ``(key, peer)``, where ``peer`` names the
# program that asks, or is empty when the system does not tell.
Confirm = Callable[["AgentKey", str], bool]

_CURVES = {
    "nistp256": (ec.SECP256R1, hashes.SHA256),
    "nistp384": (ec.SECP384R1, hashes.SHA384),
    "nistp521": (ec.SECP521R1, hashes.SHA512),
}


class ProtocolError(Exception):
    """A message that does not follow the protocol."""


@dataclass(frozen=True)
class AgentKey:
    """A key the agent can sign with; its private part never leaves it."""

    credential_id: object
    name: str
    algorithm: str
    blob: bytes = field(repr=False)
    private: object = field(repr=False)

    @property
    def fingerprint(self) -> str:
        """Return the SHA-256 fingerprint, as ``ssh-keygen -l`` shows it."""
        digest = hashlib.sha256(self.blob).digest()
        return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


@dataclass
class LoadResult:
    """The keys found in some credentials, and the names of the others."""

    keys: list[AgentKey] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def _string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _mpint(value: int) -> bytes:
    """Write an unsigned integer as an SSH ``mpint``."""
    if value == 0:
        return _string(b"")
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big")
    return _string(raw)


class _Reader:
    """Read the fields of a message, refusing what is cut short."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._at = 0

    def byte(self) -> int:
        if self._at + 1 > len(self._data):
            raise ProtocolError("message too short")
        self._at += 1
        return self._data[self._at - 1]

    def uint32(self) -> int:
        if self._at + 4 > len(self._data):
            raise ProtocolError("message too short")
        (value,) = struct.unpack_from(">I", self._data, self._at)
        self._at += 4
        return value

    def string(self) -> bytes:
        size = self.uint32()
        if self._at + size > len(self._data):
            raise ProtocolError("message too short")
        self._at += size
        return self._data[self._at - size : self._at]

    def done(self) -> bool:
        return self._at == len(self._data)


def _load_private(text: str, passwords: Iterable[str]) -> object | None:
    """Read a private key (OpenSSH or PEM), trying each password in turn."""
    data = text.strip().encode("utf-8")
    if not data:
        return None
    loader = (
        serialization.load_ssh_private_key
        if data.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----")
        else serialization.load_pem_private_key
    )
    for password in (None, *passwords):
        try:
            return loader(data, password.encode() if password else None)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            continue
    return None


def _public_blob(private: object) -> tuple[str, bytes] | None:
    """Return the algorithm name and the wire blob of the public key."""
    if not isinstance(
        private,
        (
            ed25519.Ed25519PrivateKey,
            rsa.RSAPrivateKey,
            ec.EllipticCurvePrivateKey,
        ),
    ):
        return None
    try:
        line = private.public_key().public_bytes(
            serialization.Encoding.OpenSSH,
            serialization.PublicFormat.OpenSSH,
        )
    except ValueError:
        return None
    algorithm, _, encoded = line.decode("ascii").partition(" ")
    return algorithm, base64.b64decode(encoded)


def load_keys(credentials: Iterable[Credential]) -> LoadResult:
    """Read the keys of the SSH key credentials outside the trash.

    The private key can be locked with a passphrase: the Password field of
    the credential is tried for it. A credential whose key is missing, cannot
    be read or needs another passphrase is skipped, and its name reported.
    """
    result = LoadResult()
    for credential in credentials:
        if credential.kind != SSH_KIND or credential.deleted:
            continue
        text = credential.fields.get(PRIVATE_KEY_FIELD, "")
        if not text.strip():
            continue
        private = _load_private(text, [credential.password])
        public = None if private is None else _public_blob(private)
        if public is None:
            result.skipped.append(credential.name)
            continue
        if any(item.blob == public[1] for item in result.keys):
            continue
        result.keys.append(
            AgentKey(
                credential.id,
                credential.name,
                public[0],
                public[1],
                private,
            )
        )
    return result


class Agent:
    """Answer the requests of SSH clients with a set of keys."""

    def __init__(self, keys: Iterable[AgentKey], confirm: Confirm) -> None:
        self._keys = list(keys)
        self._confirm = confirm

    @property
    def keys(self) -> list[AgentKey]:
        """Return the keys that are loaded."""
        return list(self._keys)

    def replace(self, keys: Iterable[AgentKey]) -> None:
        """Use another set of keys."""
        self._keys = list(keys)

    def clear(self) -> None:
        """Forget every key."""
        self._keys.clear()

    def handle(self, message: bytes, peer: str = "") -> bytes:
        """Answer one message (without its length prefix).

        Anything that is not understood, or not allowed, is a ``FAILURE``.
        """
        try:
            reader = _Reader(message)
            kind = reader.byte()
            if kind == REQUEST_IDENTITIES and reader.done():
                return self._identities()
            if kind == SIGN_REQUEST:
                return self._sign(reader, peer)
        except ProtocolError:
            pass
        return bytes([FAILURE])

    def _identities(self) -> bytes:
        body = b"".join(
            _string(key.blob) + _string(key.name.encode("utf-8"))
            for key in self._keys
        )
        return (
            bytes([IDENTITIES_ANSWER])
            + struct.pack(">I", len(self._keys))
            + body
        )

    def _sign(self, reader: _Reader, peer: str) -> bytes:
        blob, data = reader.string(), reader.string()
        flags = reader.uint32()
        if not reader.done():
            raise ProtocolError("unexpected data")
        key = next((item for item in self._keys if item.blob == blob), None)
        if key is None:
            return bytes([FAILURE])
        signature = _signature_algorithm(key, flags)
        if signature is None or not self._confirm(key, peer):
            return bytes([FAILURE])
        name, raw = signature(key.private, data)
        return bytes([SIGN_RESPONSE]) + _string(_string(name) + _string(raw))


def _signature_algorithm(
    key: AgentKey, flags: int
) -> Callable[[object, bytes], tuple[bytes, bytes]] | None:
    """Pick how to sign for a key, or ``None`` if it cannot be done."""
    private = key.private
    if isinstance(private, ed25519.Ed25519PrivateKey):
        return lambda k, d: (b"ssh-ed25519", k.sign(d))
    if isinstance(private, rsa.RSAPrivateKey):
        # The old ssh-rsa (SHA-1) signature is not offered.
        if flags & FLAG_RSA_SHA2_512:
            digest, name = hashes.SHA512(), b"rsa-sha2-512"
        elif flags & FLAG_RSA_SHA2_256:
            digest, name = hashes.SHA256(), b"rsa-sha2-256"
        else:
            return None
        return lambda k, d: (
            name,
            k.sign(d, padding.PKCS1v15(), digest),
        )
    if isinstance(private, ec.EllipticCurvePrivateKey):
        curve = key.algorithm.rpartition("-")[2]
        if curve not in _CURVES:
            return None
        digest_class = _CURVES[curve][1]

        def sign_ecdsa(k: object, d: bytes) -> tuple[bytes, bytes]:
            r, s = decode_dss_signature(k.sign(d, ec.ECDSA(digest_class())))
            return key.algorithm.encode(), _mpint(r) + _mpint(s)

        return sign_ecdsa
    return None
