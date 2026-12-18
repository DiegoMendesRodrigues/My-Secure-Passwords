"""The JavaScript protocol of the extension against the Python server."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from my_secure_passwords.core import browser_bridge as bb
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository

ROOT = Path(__file__).resolve().parents[1]
CLIENT = ROOT / "tests" / "js_support" / "interop_client.mjs"
NODE = shutil.which("node")
PASSWORD = "correct horse battery staple"

pytestmark = pytest.mark.skipif(NODE is None, reason="needs Node.js")


def test_the_extension_code_talks_to_the_server(
    vault_path: Path, kdf: KdfParams
) -> None:
    storage = SqliteRepository.create(vault_path)
    vault = VaultService.create(storage, PASSWORD, kdf)
    category = vault.add_category("Web", "folder")
    vault.add_credential(
        category.id,
        "Example",
        "key-round",
        url="https://www.example.com/login",
        username="ana",
        password="x7#Qp!2vLm$9Rt&Wz4Nb^Kd",
    )
    codes: list[str] = []

    def approve(name: str, code: str) -> bool:
        codes.append(code)
        return name == "Firefox test"

    server = bb.BridgeServer(
        Ed25519PrivateKey.generate(),
        bb.PairingRegistry(),
        bb.VaultBackend(service=lambda: vault, confirm=lambda k, i: True),
        approve,
    )
    process = subprocess.Popen(
        [NODE, str(CLIENT)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        cwd=ROOT,
    )
    try:
        connection = server.connection()
        result = None
        for line in process.stdout:
            message = json.loads(line)
            if "done" in message:
                result = message["done"]
                break
            if message["frame"].get("t") in ("hello", "pair"):
                connection = server.connection()  # a new conversation
            frame = json.dumps(message["frame"]).encode()
            reply = connection.handle(frame).decode()
            process.stdin.write(reply + "\n")
            process.stdin.flush()
    finally:
        process.kill()
        storage.close()
    assert result is not None and "error" not in result, result
    assert result["code"] == codes[0] and len(codes[0]) == 6
    assert result["status"] == "unlocked" and result["length"] == 12
    assert [c["username"] for c in result["found"]] == ["ana"]
    assert result["refused"] == "invalid"
    assert result["impostor"] == "bad_server"
