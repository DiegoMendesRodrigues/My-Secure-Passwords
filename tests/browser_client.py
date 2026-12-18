"""A reference extension for the tests: the same steps as the JavaScript."""

import base64
import hashlib
import json
import os
import threading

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

from my_secure_passwords import native_host
from my_secure_passwords.core import browser_bridge as bb

TIMEOUT = 10


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


class Client:
    """Talks to a :class:`Connection` the way the extension does."""

    def __init__(self, key=None, server_key: bytes | None = None) -> None:
        self.key = key or Ed25519PrivateKey.generate()
        self.public = bb._raw(self.key.public_key())
        self.server_key = server_key
        self.sas = ""
        self.n_send = 0
        self.n_recv = 0

    def connect(self, conn, pair: bool = False, name: str = "Firefox"):
        """Run the handshake; return the last frame of the server."""
        self.eph = X25519PrivateKey.generate()
        eph = bb._raw(self.eph.public_key())
        kind = "pair" if pair else "hello"
        first = {"t": kind, "v": 1, "e": b64(eph)}
        if pair:
            first.update(pk=b64(self.public), name=name)
        else:
            first["kid"] = bb.key_id(self.public)
        reply = json.loads(conn.handle(json.dumps(first).encode()))
        if reply["t"] != "challenge":
            return reply
        nonce = base64.b64decode(reply["n"])
        server_eph = base64.b64decode(reply["e"])
        who = self.public if pair else bytes.fromhex(bb.key_id(self.public))
        if pair:
            self.server_key = base64.b64decode(reply["ik"])
        assert self.server_key is not None
        transcript = bb._LABEL + bb._lp(
            kind.encode(), eph, server_eph, nonce, who, self.server_key
        )
        Ed25519PublicKey.from_public_bytes(self.server_key).verify(
            base64.b64decode(reply["s"]), b"server" + transcript
        )
        self.sas = bb.pairing_code(transcript)
        secret = self.eph.exchange(
            X25519PublicKey.from_public_bytes(server_eph)
        )
        keys = HKDF(
            hashes.SHA256(),
            64,
            nonce,
            bb._LABEL + b" keys" + hashlib.sha256(transcript).digest(),
        ).derive(secret)
        self.send_key, self.recv_key = keys[:32], keys[32:]
        auth = {"t": "auth", "s": b64(self.key.sign(b"client" + transcript))}
        raw = conn.handle(json.dumps(auth).encode())
        reply = json.loads(raw)
        if reply["t"] == "error":
            return reply
        return self.open(reply)

    def frame(self, request: dict, counter: int | None = None) -> bytes:
        n = self.n_send if counter is None else counter
        data = AESGCM(self.send_key).encrypt(
            b"\x00" * 4 + n.to_bytes(8, "big"),
            json.dumps(request).encode(),
            b"c2s" + n.to_bytes(8, "big"),
        )
        self.n_send = n + 1
        return json.dumps({"t": "m", "n": n, "d": b64(data)}).encode()

    def open(self, reply: dict) -> dict:
        n = reply["n"]
        assert n == self.n_recv
        self.n_recv += 1
        plain = AESGCM(self.recv_key).decrypt(
            b"\x00" * 4 + n.to_bytes(8, "big"),
            base64.b64decode(reply["d"]),
            b"s2c" + n.to_bytes(8, "big"),
        )
        return json.loads(plain)

    def ask(self, conn, **request) -> dict:
        raw = conn.handle(self.frame(request))
        reply = json.loads(raw)
        if reply["t"] == "error":
            return reply
        return self.open(reply)


class FakeFirefox:
    """Runs the host with pipes for stdin and stdout, like Firefox."""

    def __init__(self, location: str) -> None:
        in_r, self._in_w = os.pipe()
        self._out_r, out_w = os.pipe()
        self._stdin = os.fdopen(in_r, "rb")
        self._stdout = os.fdopen(out_w, "wb")
        self._to_host = os.fdopen(self._in_w, "wb")
        self._from_host = os.fdopen(self._out_r, "rb")
        self.code: list[int] = []
        self._thread = threading.Thread(
            target=lambda: self.code.append(
                native_host.run(self._stdin, self._stdout, location)
            ),
            daemon=True,
        )
        self._thread.start()

    def handle(self, frame: bytes) -> bytes:
        """Send a message and return the host's answer."""
        native_host.write_browser_message(self._to_host, frame)
        answer = native_host.read_browser_message(self._from_host)
        assert answer is not None
        return answer

    def quit(self) -> None:
        self._to_host.close()
        self._thread.join(TIMEOUT)
        assert not self._thread.is_alive()
        self._stdout.close()
        self._from_host.close()
        self._stdin.close()
