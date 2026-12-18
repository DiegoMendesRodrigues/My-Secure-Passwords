"""Protocol between the browser extension and the application (no GUI).

The extension talks to a tiny native host that only forwards bytes to the
application, so this module treats every frame as untrusted. A frame is a
JSON object. The conversation has three parts:

1. *Handshake.* The extension owns an Ed25519 key (kept in the browser,
   not exportable) and the application owns an Ed25519 identity key. Both
   sides add a fresh X25519 key and the application a random nonce, and
   both sign the whole transcript, so each proves who it is and a frame
   from an old conversation is useless. The session keys come from HKDF
   over the X25519 secret and the transcript.
2. *Pairing.* An unknown extension sends ``pair`` instead of ``hello``.
   Both sides show a 6 digit code taken from the transcript; the user
   compares them and approves in the application. A man in the middle
   would produce different codes. The application then remembers the key
   of the extension, and the extension pins the key of the application.
3. *Requests.* Every later frame is AES-256-GCM with a strictly increasing
   counter (a repeated, skipped or altered frame ends the conversation).
   The requests are ``status``, ``find``, ``get_secret``, ``generate``,
   ``save``, ``update_password`` and ``associate``.

Secrets are returned only for a credential that matches the page and,
when the settings ask for it, after the user confirms. Nothing here logs
names, addresses or passwords.
"""

import base64
import binascii
import dataclasses
import hashlib
import hmac
import json
import os
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from my_secure_passwords.core import password_generator, site_match, structures
from my_secure_passwords.core.errors import (
    ConflictError,
    LockedError,
    NotFoundError,
    ValidationError,
    VaultError,
)
from my_secure_passwords.core.strength import password_score
from my_secure_passwords.core.vault_service import (
    DEFAULT_CATEGORY_ICON,
    VaultService,
)
from my_secure_passwords.models.entities import Category, Credential

PROTOCOL_VERSION = 1
MAX_FRAME = 64 * 1024
MAX_REQUESTS_PER_MINUTE = 120
MAX_PAIR_REQUESTS_PER_MINUTE = 5
# Checking a typed password against the stored ones tells whether they are
# equal, so it is limited much harder than the other requests.
MAX_LOOKUPS_PER_MINUTE = 10
MAX_NAME = 64
MAX_PASSWORD = 1024
MAX_TEXT = 256
MAX_MATCHES = 50
BROWSER_CATEGORY = "Browser"
CREDENTIAL_ICON = "globe"

_LABEL = b"msp-browser-v1"
_NONCE_SIZE = 32
_KEY_ID_SIZE = 16

# Asks the user: ``(kind, info) -> approved``. ``kind`` is ``fill``,
# ``save``, ``update`` or ``associate``; ``info`` has ``name``,
# ``username`` and ``host`` for the dialog. It may block.
Confirm = Callable[[str, dict[str, str]], bool]
# Asks the user to compare a pairing code: ``(name, code) -> approved``.
ApprovePairing = Callable[[str, str], bool]


class BridgeError(Exception):
    """A frame breaks the protocol; the conversation ends."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: Any, size: int | None = None) -> bytes:
    if not isinstance(text, str) or len(text) > MAX_FRAME:
        raise BridgeError("bad_frame")
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise BridgeError("bad_frame") from None
    if size is not None and len(data) != size:
        raise BridgeError("bad_frame")
    return data


def _lp(*parts: bytes) -> bytes:
    """Join parts with a length in front of each, so none can blur."""
    return b"".join(len(part).to_bytes(2, "big") + part for part in parts)


def _raw(public: Ed25519PublicKey | X25519PublicKey) -> bytes:
    return public.public_bytes(Encoding.Raw, PublicFormat.Raw)


def key_id(public_key: bytes) -> str:
    """Return the short identifier of the public key of an extension."""
    return hashlib.sha256(public_key).hexdigest()[: _KEY_ID_SIZE * 2]


def pairing_code(transcript: bytes) -> str:
    """Return the 6 digit code that both sides show while pairing."""
    digest = hashlib.sha256(b"sas" + transcript).digest()
    return f"{int.from_bytes(digest[:4], 'big') % 1_000_000:06d}"


@dataclass(frozen=True)
class Pairing:
    """An extension that the user approved."""

    key_id: str
    name: str
    public_key: bytes
    created_at: float


class PairingRegistry:
    """The approved extensions, kept by the caller through ``save``."""

    def __init__(
        self,
        items: list[Pairing] | None = None,
        save: Callable[[str], None] | None = None,
    ) -> None:
        self._items = {item.key_id: item for item in items or []}
        self._save = save

    @classmethod
    def from_json(
        cls, text: str, save: Callable[[str], None] | None = None
    ) -> "PairingRegistry":
        """Read the registry from its text form; bad text gives none."""
        items: list[Pairing] = []
        try:
            for entry in json.loads(text or "[]"):
                public = base64.b64decode(entry["key"], validate=True)
                if len(public) != 32:
                    continue
                items.append(
                    Pairing(
                        key_id(public),
                        str(entry["name"])[:MAX_NAME],
                        public,
                        float(entry["created"]),
                    )
                )
        except (ValueError, KeyError, TypeError, binascii.Error):
            items = []
        return cls(items, save)

    def to_json(self) -> str:
        """Return the text form of the registry."""
        return json.dumps(
            [
                {
                    "name": item.name,
                    "key": _b64(item.public_key),
                    "created": item.created_at,
                }
                for item in self._items.values()
            ]
        )

    def get(self, identifier: str) -> Pairing | None:
        """Return a pairing by key id."""
        return self._items.get(identifier)

    def all(self) -> list[Pairing]:
        """Return every pairing, oldest first."""
        return sorted(self._items.values(), key=lambda p: p.created_at)

    def add(self, name: str, public_key: bytes) -> Pairing:
        """Remember an approved extension."""
        item = Pairing(key_id(public_key), name, public_key, time.time())
        self._items[item.key_id] = item
        self._changed()
        return item

    def remove(self, identifier: str) -> None:
        """Forget an extension; its conversations stop working."""
        if self._items.pop(identifier, None) is not None:
            self._changed()

    def _changed(self) -> None:
        if self._save is not None:
            self._save(self.to_json())


class _Window:
    """Count events in the last minute."""

    def __init__(self, limit: int, clock: Callable[[], float]) -> None:
        self._limit = limit
        self._clock = clock
        self._times: list[float] = []

    def allow(self) -> bool:
        now = self._clock()
        self._times = [t for t in self._times if now - t < 60]
        if len(self._times) >= self._limit:
            return False
        self._times.append(now)
        return True


class BridgeServer:
    """Open conversations with extensions on behalf of the application."""

    def __init__(
        self,
        identity: Ed25519PrivateKey,
        registry: PairingRegistry,
        backend: "Backend",
        approve_pairing: ApprovePairing,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.identity = identity
        self.registry = registry
        self.backend = backend
        self.approve_pairing = approve_pairing
        self._clock = clock
        self._pairs = _Window(MAX_PAIR_REQUESTS_PER_MINUTE, clock)

    @property
    def identity_public(self) -> bytes:
        """Return the public key that extensions pin."""
        return _raw(self.identity.public_key())

    def connection(self) -> "Connection":
        """Return the state of a new conversation."""
        return Connection(self)

    def allow_pairing_attempt(self) -> bool:
        """Limit how often unknown extensions can ask to pair."""
        return self._pairs.allow()


class Connection:
    """One conversation: handshake, then encrypted requests."""

    def __init__(self, server: BridgeServer) -> None:
        self._server = server
        self._state = "new"
        self._transcript = b""
        self._server_eph: X25519PrivateKey | None = None
        self._client_eph = b""
        self._nonce = b""
        self._mode = ""
        self._client_pk = b""
        self._pairing: Pairing | None = None
        self._name = ""
        self._recv_key = b""
        self._send_key = b""
        self._recv_n = 0
        self._send_n = 0
        self._requests = _Window(MAX_REQUESTS_PER_MINUTE, server._clock)

    @property
    def closed(self) -> bool:
        """Tell whether the conversation ended."""
        return self._state == "closed"

    @property
    def ready(self) -> bool:
        """Tell whether requests are accepted."""
        return self._state == "ready"

    @property
    def pairing(self) -> Pairing | None:
        """Return the extension on the other side, once known."""
        return self._pairing

    def close(self) -> None:
        """End the conversation and forget the keys."""
        self._state = "closed"
        self._recv_key = self._send_key = b""
        self._server_eph = None

    def handle(self, frame: bytes) -> bytes:
        """Answer a frame. A broken frame gets an error and ends it."""
        try:
            return self._dispatch(frame)
        except BridgeError as error:
            self.close()
            return self._plain({"t": "error", "code": error.code})

    # Handshake

    def _dispatch(self, frame: bytes) -> bytes:
        if self._state == "closed" or len(frame) > MAX_FRAME:
            raise BridgeError("bad_frame")
        try:
            message = json.loads(frame)
        except (ValueError, UnicodeDecodeError):
            raise BridgeError("bad_frame") from None
        if not isinstance(message, dict):
            raise BridgeError("bad_frame")
        kind = message.get("t")
        if self._state == "new" and kind in ("hello", "pair"):
            return self._challenge(kind, message)
        if self._state == "challenged" and kind == "auth":
            return self._authenticate(message)
        if self._state == "ready" and kind == "m":
            return self._request(message)
        raise BridgeError("bad_state")

    def _challenge(self, kind: str, message: dict) -> bytes:
        if message.get("v") != PROTOCOL_VERSION:
            raise BridgeError("bad_version")
        self._client_eph = _unb64(message.get("e"), 32)
        if kind == "hello":
            identifier = message.get("kid")
            pairing = (
                self._server.registry.get(identifier)
                if isinstance(identifier, str)
                else None
            )
            if pairing is None:
                raise BridgeError("not_paired")
            self._pairing = pairing
            self._client_pk = pairing.public_key
            who = bytes.fromhex(pairing.key_id)
        else:
            if not self._server.allow_pairing_attempt():
                raise BridgeError("busy")
            self._client_pk = _unb64(message.get("pk"), 32)
            name = message.get("name")
            if not isinstance(name, str) or not name.strip():
                raise BridgeError("bad_frame")
            self._name = (
                "".join(c for c in name if c.isprintable())[:MAX_NAME].strip()
                or "Firefox"
            )
            who = self._client_pk
        self._mode = kind
        self._nonce = os.urandom(_NONCE_SIZE)
        self._server_eph = X25519PrivateKey.generate()
        server_eph = _raw(self._server_eph.public_key())
        self._transcript = _LABEL + _lp(
            kind.encode(),
            self._client_eph,
            server_eph,
            self._nonce,
            who,
            self._server.identity_public,
        )
        signature = self._server.identity.sign(b"server" + self._transcript)
        reply: dict[str, Any] = {
            "t": "challenge",
            "n": _b64(self._nonce),
            "e": _b64(server_eph),
            "s": _b64(signature),
        }
        if kind == "pair":
            reply["ik"] = _b64(self._server.identity_public)
        self._state = "challenged"
        return self._plain(reply)

    def _authenticate(self, message: dict) -> bytes:
        signature = _unb64(message.get("s"), 64)
        try:
            Ed25519PublicKey.from_public_bytes(self._client_pk).verify(
                signature, b"client" + self._transcript
            )
        except (InvalidSignature, ValueError):
            raise BridgeError("bad_signature") from None
        assert self._server_eph is not None
        try:
            secret = self._server_eph.exchange(
                X25519PublicKey.from_public_bytes(self._client_eph)
            )
        except ValueError:
            raise BridgeError("bad_frame") from None
        keys = HKDF(
            hashes.SHA256(),
            64,
            self._nonce,
            _LABEL + b" keys" + hashlib.sha256(self._transcript).digest(),
        ).derive(secret)
        self._recv_key, self._send_key = keys[:32], keys[32:]
        self._server_eph = None
        if self._mode == "pair":
            code = pairing_code(self._transcript)
            if not self._server.approve_pairing(self._name, code):
                raise BridgeError("denied")
            self._pairing = self._server.registry.add(
                self._name, self._client_pk
            )
        self._state = "ready"
        return self._seal({"type": "ready", "ok": True, "v": PROTOCOL_VERSION})

    # Requests

    def _request(self, message: dict) -> bytes:
        counter = message.get("n")
        if counter != self._recv_n or isinstance(counter, bool):
            raise BridgeError("bad_counter")
        ciphertext = _unb64(message.get("d"))
        try:
            plain = AESGCM(self._recv_key).decrypt(
                self._nonce_for(counter),
                ciphertext,
                b"c2s" + counter.to_bytes(8, "big"),
            )
            request = json.loads(plain)
        except (InvalidTag, ValueError, UnicodeDecodeError):
            raise BridgeError("bad_frame") from None
        self._recv_n += 1
        if not isinstance(request, dict):
            raise BridgeError("bad_frame")
        # A pairing that was revoked ends the conversation at once.
        current = self._pairing
        if current is None or (
            self._server.registry.get(current.key_id) is None
        ):
            raise BridgeError("revoked")
        if not self._requests.allow():
            return self._seal(
                {"id": request.get("id"), "ok": False, "error": "busy"}
            )
        return self._seal(self._answer(request))

    def _answer(self, request: dict) -> dict:
        identifier = request.get("id")
        if not isinstance(identifier, int | str) or isinstance(
            identifier, bool
        ):
            identifier = None
        try:
            result = self._server.backend.handle(request)
        except BridgeError:
            raise
        except LockedError:
            return {"id": identifier, "ok": False, "error": "locked"}
        except (ValidationError, NotFoundError):
            return {"id": identifier, "ok": False, "error": "invalid"}
        except ConflictError:
            return {"id": identifier, "ok": False, "error": "conflict"}
        except VaultError:
            return {"id": identifier, "ok": False, "error": "failed"}
        except (KeyError, TypeError, ValueError, AttributeError):
            return {"id": identifier, "ok": False, "error": "invalid"}
        return {"id": identifier, "ok": True, **result}

    # Framing

    @staticmethod
    def _nonce_for(counter: int) -> bytes:
        return b"\x00" * 4 + counter.to_bytes(8, "big")

    def _seal(self, payload: dict) -> bytes:
        counter = self._send_n
        self._send_n += 1
        data = AESGCM(self._send_key).encrypt(
            self._nonce_for(counter),
            json.dumps(payload, separators=(",", ":")).encode(),
            b"s2c" + counter.to_bytes(8, "big"),
        )
        return self._plain({"t": "m", "n": counter, "d": _b64(data)})

    @staticmethod
    def _plain(message: dict) -> bytes:
        return json.dumps(message, separators=(",", ":")).encode()


class Backend:
    """What the requests do; the application supplies the vault."""

    def handle(self, request: dict) -> dict:
        """Run a request and return the fields of the answer."""
        raise NotImplementedError


@dataclass
class VaultBackend(Backend):
    """Answer the requests from an unlocked vault.

    Attributes:
        service: Returns the vault service, or ``None`` while locked.
        confirm: Asks the user (see :data:`Confirm`).
        confirm_fill: Ask before every secret is released.
        activity: Called after a fill that the user approved, so it counts
            as use of the application (it restarts the idle lock).
    """

    service: Callable[[], VaultService | None]
    confirm: Confirm
    confirm_fill: Callable[[], bool] = lambda: True
    activity: Callable[[], None] = lambda: None
    handlers: dict[str, Callable[[dict], dict]] = field(init=False, repr=False)
    _lookups: "_Window" = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.handlers = {
            "status": self._status,
            "find": self._find,
            "get_secret": self._get_secret,
            "generate": self._generate,
            "save": self._save,
            "update_password": self._update_password,
            "associate": self._associate,
            "lookup": self._lookup,
        }
        self._lookups = _Window(MAX_LOOKUPS_PER_MINUTE, time.monotonic)

    def handle(self, request: dict) -> dict:
        handler = self.handlers.get(str(request.get("type")))
        if handler is None:
            raise ValidationError("unknown request")
        return handler(request)

    # Helpers

    def _vault(self) -> VaultService:
        service = self.service()
        if service is None or service.is_locked:
            raise LockedError("the vault is locked")
        return service

    @staticmethod
    def _origin(request: dict) -> site_match.Origin:
        url = request.get("origin")
        origin = (
            site_match.parse_origin(url)
            if isinstance(url, str) and len(url) <= 2048
            else None
        )
        if origin is None:
            raise ValidationError("the page is not trusted")
        return origin

    @staticmethod
    def _text(request: dict, name: str, limit: int = MAX_TEXT) -> str:
        value = request.get(name, "")
        if not isinstance(value, str) or len(value) > limit:
            raise ValidationError(f"{name} is not valid")
        return value

    def _matching(
        self, service: VaultService, origin: site_match.Origin
    ) -> list[Credential]:
        usable = [
            item
            for item in service.all_credentials()
            if "password" in structures.field_keys(item.kind)
        ]
        return site_match.find(origin, usable)

    def _credential(
        self,
        service: VaultService,
        request: dict,
        origin: site_match.Origin,
    ) -> Credential:
        try:
            wanted = uuid.UUID(self._text(request, "credential"))
        except ValueError:
            raise ValidationError("credential is not valid") from None
        for item in self._matching(service, origin):
            if item.id == wanted:
                return item
        raise NotFoundError("no credential matches the page")

    @staticmethod
    def _info(item: Credential, origin: site_match.Origin) -> dict:
        return {
            "name": item.name,
            "username": item.username,
            "host": origin.host,
        }

    # Requests

    def _status(self, request: dict) -> dict:
        service = self.service()
        locked = service is None or service.is_locked
        return {"state": "locked" if locked else "unlocked"}

    def _find(self, request: dict) -> dict:
        origin = self._origin(request)
        service = self._vault()
        found = self._matching(service, origin)[:MAX_MATCHES]
        return {
            "credentials": [
                {
                    "id": str(item.id),
                    "name": item.name,
                    "username": item.username,
                    "icon": item.icon,
                }
                for item in found
            ]
        }

    def _get_secret(self, request: dict) -> dict:
        origin = self._origin(request)
        service = self._vault()
        item = self._credential(service, request, origin)
        if self.confirm_fill() and not self.confirm(
            "fill", self._info(item, origin)
        ):
            return {"denied": True}
        self.activity()
        return {"username": item.username, "password": item.password}

    def _lookup(self, request: dict) -> dict:
        """Say whether a login that the user just made is already stored.

        The answer is ``new`` (no credential has this user name), ``same``
        (it has this password), ``changed`` (another password; the answer
        names the credential) or ``unknown`` (no user name and no single
        credential to compare with). A password is never returned.
        """
        origin = self._origin(request)
        service = self._vault()
        username = self._text(request, "username")
        password = self._text(request, "password", MAX_PASSWORD)
        if not password:
            raise ValidationError("the password is required")
        if not self._lookups.allow():
            return {"state": "busy"}
        found = self._matching(service, origin)
        if username:
            found = [item for item in found if item.username == username]
            if not found:
                return {"state": "new"}
        elif len(found) != 1:
            return {"state": "unknown"}
        typed = password.encode("utf-8")
        for item in found:
            if verify_digest(item.password.encode("utf-8"), typed):
                return {"state": "same"}
        return {
            "state": "changed",
            "credential": str(found[0].id),
            "name": found[0].name,
            "username": found[0].username,
        }

    def _generate(self, request: dict) -> dict:
        self._vault()
        raw = request.get("options", {})
        if not isinstance(raw, dict):
            raise ValidationError("options are not valid")
        flags = ("uppercase", "lowercase", "digits", "symbols", "latin")
        if not set(raw) <= {"length", *flags}:
            raise ValidationError("options are not valid")
        values: dict[str, Any] = {}
        if "length" in raw:
            values["length"] = raw["length"]
        for name in flags:
            if name in raw:
                values[name] = raw[name]
        try:
            options = password_generator.GeneratorOptions(**values)
        except TypeError:
            raise ValidationError("options are not valid") from None
        password = password_generator.generate_password(options)
        return {"password": password, "score": password_score(password)}

    def _save(self, request: dict) -> dict:
        origin = self._origin(request)
        service = self._vault()
        username = self._text(request, "username")
        password = self._text(request, "password", MAX_PASSWORD)
        if not username.strip() or not password:
            raise ValidationError("user name and password are required")
        name = self._text(request, "title").strip() or origin.host
        info = {"name": name, "username": username, "host": origin.host}
        if not self.confirm("save", info):
            return {"denied": True}
        category = self._browser_category(service)
        url = f"{origin.scheme}://{origin.host}"
        if origin.port is not None:
            url += f":{origin.port}"
        saved = service.add_credential(
            category.id,
            name,
            CREDENTIAL_ICON,
            url=url,
            username=username,
            password=password,
        )
        self.activity()
        return {"credential": str(saved.id)}

    def _browser_category(self, service: VaultService) -> Category:
        for category in service.categories():
            if (
                category.parent_id is None
                and category.name == BROWSER_CATEGORY
            ):
                return category
        return service.add_category(BROWSER_CATEGORY, DEFAULT_CATEGORY_ICON)

    def _update_password(self, request: dict) -> dict:
        origin = self._origin(request)
        service = self._vault()
        item = self._credential(service, request, origin)
        password = self._text(request, "password", MAX_PASSWORD)
        if not password:
            raise ValidationError("the password is required")
        if not self.confirm("update", self._info(item, origin)):
            return {"denied": True}
        changed = dataclasses.replace(item, password=password)
        try:
            service.save_credential(changed)
        except ConflictError:
            fresh = self._credential(service, request, origin)
            service.save_credential(
                dataclasses.replace(fresh, password=password)
            )
        self.activity()
        return {}

    def _associate(self, request: dict) -> dict:
        origin = self._origin(request)
        service = self._vault()
        try:
            wanted = uuid.UUID(self._text(request, "credential"))
        except ValueError:
            raise ValidationError("credential is not valid") from None
        item = next(
            (
                c
                for c in service.all_credentials()
                if c.id == wanted
                and "password" in structures.field_keys(c.kind)
            ),
            None,
        )
        if item is None:
            raise NotFoundError("no such credential")
        hosts = site_match.split_sites(item.sites)
        if origin.host in hosts or site_match.matches(origin, item):
            return {}
        if not self.confirm("associate", self._info(item, origin)):
            return {"denied": True}
        hosts.append(origin.host)
        if len(hosts) > site_match.MAX_SITES:
            raise ValidationError("too many sites")
        service.save_credential(
            dataclasses.replace(item, sites=site_match.join_sites(hosts))
        )
        return {}


def verify_digest(a: bytes, b: bytes) -> bool:
    """Compare two secrets in constant time."""
    return hmac.compare_digest(a, b)
