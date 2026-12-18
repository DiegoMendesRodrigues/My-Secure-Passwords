"""Tests of the protocol between the browser extension and the app."""

import dataclasses
import json
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from browser_client import Client, b64
from my_secure_passwords.core import browser_bridge as bb
from my_secure_passwords.core.vault_format import KdfParams
from my_secure_passwords.core.vault_service import VaultService
from my_secure_passwords.models.sqlite_repository import SqliteRepository

PASSWORD = "correct horse battery staple"
SITE = "https://www.example.com/login"
SECRET = "x7#Qp!2vLm$9Rt&Wz4Nb^Kd"


class Ui:
    """Answers the questions of the bridge, and remembers them."""

    def __init__(self) -> None:
        self.answer = True
        self.asked: list[tuple[str, dict]] = []
        self.pairing_answer = True
        self.codes: list[str] = []
        self.activity = 0

    def confirm(self, kind: str, info: dict) -> bool:
        self.asked.append((kind, info))
        return self.answer

    def approve(self, name: str, code: str) -> bool:
        self.codes.append(code)
        return self.pairing_answer


@pytest.fixture
def vault(vault_path: Path, kdf: KdfParams):
    storage = SqliteRepository.create(vault_path)
    service = VaultService.create(storage, PASSWORD, kdf)
    yield service
    storage.close()


@pytest.fixture
def ui() -> Ui:
    return Ui()


@pytest.fixture
def server(vault: VaultService, ui: Ui) -> bb.BridgeServer:
    def activity() -> None:
        ui.activity += 1

    backend = bb.VaultBackend(
        service=lambda: vault, confirm=ui.confirm, activity=activity
    )
    return bb.BridgeServer(
        Ed25519PrivateKey.generate(),
        bb.PairingRegistry(),
        backend,
        ui.approve,
    )


def _paired(server: bb.BridgeServer) -> tuple[Client, bb.Connection]:
    client = Client()
    conn = server.connection()
    reply = client.connect(conn, pair=True)
    assert reply["ok"] is True
    return client, conn


def _reconnect(server: bb.BridgeServer, client: Client):
    conn = server.connection()
    client.n_send = client.n_recv = 0
    assert client.connect(conn)["ok"] is True
    return conn


def _add(vault: VaultService, url: str = SITE, **kw):
    category = vault.add_category("Web", "folder")
    return vault.add_credential(
        category.id,
        "Example",
        "key-round",
        url=url,
        username="ana",
        password=SECRET,
        **kw,
    )


# Pairing and handshake


def test_pairing_needs_the_user_and_shows_the_same_code(server, ui) -> None:
    client, _ = _paired(server)
    assert ui.codes == [client.sas]
    assert len(client.sas) == 6
    assert server.registry.get(bb.key_id(client.public)) is not None


def test_denied_pairing_stores_nothing(server, ui) -> None:
    ui.pairing_answer = False
    conn = server.connection()
    reply = Client().connect(conn, pair=True)
    assert reply == {"t": "error", "code": "denied"}
    assert conn.closed
    assert server.registry.all() == []


def test_paired_extension_reconnects_without_asking(server, ui) -> None:
    client, _ = _paired(server)
    ui.codes.clear()
    conn = _reconnect(server, client)
    assert ui.codes == []
    assert client.ask(conn, id=1, type="status")["ok"] is True


def test_unknown_extension_cannot_say_hello(server) -> None:
    conn = server.connection()
    reply = Client().connect(conn)
    assert reply == {"t": "error", "code": "not_paired"}


def test_a_different_key_cannot_use_a_known_id(server) -> None:
    client, _ = _paired(server)
    impostor = Client(server_key=server.identity_public)
    impostor.public = client.public  # claims the id but holds another key
    reply = impostor.connect(server.connection())
    assert reply["t"] == "error" and reply["code"] == "bad_signature"


def test_revoked_pairing_stops_a_conversation(server) -> None:
    client, conn = _paired(server)
    server.registry.remove(bb.key_id(client.public))
    assert client.ask(conn, id=1, type="status")["code"] == "revoked"
    assert conn.closed


def test_pairing_attempts_are_limited(server) -> None:
    results = [
        Client().connect(server.connection(), pair=True) for _ in range(7)
    ]
    assert any(r.get("code") == "busy" for r in results)


def test_registry_round_trips_through_text(server) -> None:
    client, _ = _paired(server)
    saved: list[str] = []
    restored = bb.PairingRegistry.from_json(
        server.registry.to_json(), saved.append
    )
    assert restored.get(bb.key_id(client.public)).name == "Firefox"
    assert bb.PairingRegistry.from_json("not json").all() == []


# Framing


def test_repeated_skipped_or_altered_frames_end_the_conversation(
    server,
) -> None:
    client, conn = _paired(server)
    frame = client.frame({"id": 1, "type": "status"})
    assert json.loads(conn.handle(frame))["t"] == "m"
    replay = json.loads(conn.handle(frame))
    assert replay == {"t": "error", "code": "bad_counter"}
    assert conn.closed

    client, conn = _paired(server)
    skipped = client.frame({"id": 1, "type": "status"}, counter=5)
    assert json.loads(conn.handle(skipped))["code"] == "bad_counter"

    client, conn = _paired(server)
    message = json.loads(client.frame({"id": 1, "type": "status"}))
    data = bytearray(__import__("base64").b64decode(message["d"]))
    data[0] ^= 1
    message["d"] = b64(bytes(data))
    assert (
        json.loads(conn.handle(json.dumps(message).encode()))["code"]
        == "bad_frame"
    )


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"not json",
        b"[]",
        b'{"t": "m"}',
        b'{"t": "auth"}',
        b'{"t":"hello","v":2,"e":"AA=="}',
        b"x" * (bb.MAX_FRAME + 1),
    ],
)
def test_garbage_is_refused(server, frame: bytes) -> None:
    conn = server.connection()
    reply = json.loads(conn.handle(frame))
    assert reply["t"] == "error"
    assert conn.closed


def test_requests_before_the_handshake_are_refused(server) -> None:
    conn = server.connection()
    reply = json.loads(conn.handle(b'{"t":"m","n":0,"d":"AAAA"}'))
    assert reply["code"] == "bad_state"


def test_request_rate_is_limited(server) -> None:
    client, conn = _paired(server)
    answers = [
        client.ask(conn, id=i, type="status")
        for i in range(bb.MAX_REQUESTS_PER_MINUTE + 5)
    ]
    assert answers[-1]["error"] == "busy"


# Requests


def test_status_follows_the_lock(server, vault) -> None:
    client, conn = _paired(server)
    assert client.ask(conn, id=1, type="status")["state"] == "unlocked"
    vault.lock()
    assert client.ask(conn, id=2, type="status")["state"] == "locked"
    assert (
        client.ask(conn, id=3, type="find", origin=SITE)["error"] == "locked"
    )


def test_find_lists_matches_without_secrets(server, vault) -> None:
    _add(vault)
    client, conn = _paired(server)
    reply = client.ask(
        conn, id=1, type="find", origin="https://mail.example.com/"
    )
    assert [c["username"] for c in reply["credentials"]] == ["ana"]
    assert SECRET not in json.dumps(reply)
    other = client.ask(conn, id=2, type="find", origin="https://example.org/")
    assert other["credentials"] == []
    http = client.ask(
        conn, id=3, type="find", origin="http://www.example.com/"
    )
    assert http["error"] == "invalid"


def test_secret_needs_a_matching_page_and_the_user(server, vault, ui) -> None:
    item = _add(vault)
    client, conn = _paired(server)
    wrong = client.ask(
        conn,
        id=1,
        type="get_secret",
        credential=str(item.id),
        origin="https://evil.example.org/",
    )
    assert wrong["error"] == "invalid" and ui.asked == []
    ui.answer = False
    denied = client.ask(
        conn, id=2, type="get_secret", credential=str(item.id), origin=SITE
    )
    assert denied["denied"] is True and "password" not in denied
    ui.answer = True
    ok = client.ask(
        conn, id=3, type="get_secret", credential=str(item.id), origin=SITE
    )
    assert (ok["username"], ok["password"]) == ("ana", SECRET)
    assert ui.activity == 1


def test_generate_uses_the_app_rules(server) -> None:
    client, conn = _paired(server)
    reply = client.ask(
        conn, id=1, type="generate", options={"length": 20, "symbols": False}
    )
    assert len(reply["password"]) == 20 and 0 <= reply["score"] <= 10
    bad = client.ask(conn, id=2, type="generate", options={"length": 3})
    assert bad["error"] == "invalid"
    bad = client.ask(conn, id=3, type="generate", options={"nope": 1})
    assert bad["error"] == "invalid"


def test_save_creates_a_credential_after_confirmation(
    server, vault, ui
) -> None:
    client, conn = _paired(server)
    ui.answer = False
    denied = client.ask(
        conn, id=1, type="save", origin=SITE, username="bob", password="pw1"
    )
    assert denied["denied"] is True and vault.all_credentials() == []
    ui.answer = True
    reply = client.ask(
        conn,
        id=2,
        type="save",
        origin=SITE,
        username="bob",
        password="pw1",
        title="My site",
    )
    assert reply["ok"]
    saved = vault.all_credentials()
    assert [(c.name, c.username, c.url) for c in saved] == [
        ("My site", "bob", "https://www.example.com")
    ]
    assert [c.name for c in vault.categories()] == ["Browser"]
    client.ask(
        conn, id=3, type="save", origin=SITE, username="eve", password="pw2"
    )
    assert [c.name for c in vault.categories()] == ["Browser"]
    empty = client.ask(
        conn, id=4, type="save", origin=SITE, username="", password="x"
    )
    assert empty["error"] == "invalid"


def test_update_password_stamps_the_change(server, vault, ui) -> None:
    item = _add(vault)
    client, conn = _paired(server)
    reply = client.ask(
        conn,
        id=1,
        type="update_password",
        credential=str(item.id),
        origin=SITE,
        password="new-Pass-9#",
    )
    assert reply["ok"]
    stored = vault.all_credentials()[0]
    assert stored.password == "new-Pass-9#" and stored.password_changed_at
    assert ui.asked[-1][0] == "update"
    elsewhere = client.ask(
        conn,
        id=2,
        type="update_password",
        credential=str(item.id),
        origin="https://evil.org/",
        password="zzz",
    )
    assert elsewhere["error"] == "invalid"
    assert vault.all_credentials()[0].password == "new-Pass-9#"


def test_associate_adds_a_site_only_with_the_user(server, vault, ui) -> None:
    item = _add(vault)
    client, conn = _paired(server)
    ui.answer = False
    assert client.ask(
        conn,
        id=1,
        type="associate",
        credential=str(item.id),
        origin="https://login.partner.org/",
    )["denied"]
    assert vault.all_credentials()[0].sites == ""
    ui.answer = True
    assert client.ask(
        conn,
        id=2,
        type="associate",
        credential=str(item.id),
        origin="https://login.partner.org/",
    )["ok"]
    assert vault.all_credentials()[0].sites == "login.partner.org"
    found = client.ask(
        conn, id=3, type="find", origin="https://www.partner.org/"
    )
    assert len(found["credentials"]) == 1
    asked = len(ui.asked)
    client.ask(
        conn, id=4, type="associate", credential=str(item.id), origin=SITE
    )
    assert len(ui.asked) == asked  # already belongs: no question


def test_unknown_and_malformed_requests_are_refused(server) -> None:
    client, conn = _paired(server)
    assert (
        client.ask(conn, id=1, type="delete_everything")["error"] == "invalid"
    )
    assert client.ask(conn, id=2, type="find")["error"] == "invalid"
    assert (
        client.ask(
            conn, id=3, type="get_secret", credential="nope", origin=SITE
        )["error"]
        == "invalid"
    )
    assert (
        client.ask(
            conn,
            id=4,
            type="get_secret",
            credential=str(uuid.uuid4()),
            origin=SITE,
        )["error"]
        == "invalid"
    )


def test_sites_survive_in_the_encrypted_record(vault) -> None:
    item = _add(vault)
    item = vault.save_credential(
        dataclasses.replace(item, sites="a.example.org", site_match="host")
    )
    stored = vault.all_credentials()[0]
    assert (stored.sites, stored.site_match) == ("a.example.org", "host")

    from my_secure_passwords.core.errors import ValidationError

    with pytest.raises(ValidationError):
        vault.save_credential(dataclasses.replace(item, site_match="other"))


def test_lookup_tells_new_same_and_changed_without_the_password(
    server, vault
) -> None:
    item = _add(vault)
    client, conn = _paired(server)

    def ask(**fields):
        return client.ask(conn, id=1, type="lookup", origin=SITE, **fields)

    assert ask(username="bob", password="pw")["state"] == "new"
    assert ask(username="ana", password=SECRET)["state"] == "same"
    changed = ask(username="ana", password="other")
    assert changed["state"] == "changed"
    assert changed["credential"] == str(item.id)
    assert SECRET not in json.dumps(changed)
    # No user name: judged against the single credential of the site.
    assert ask(username="", password="other")["state"] == "changed"
    wrong_page = client.ask(
        conn,
        id=2,
        type="lookup",
        origin="https://evil.example.org/",
        username="ana",
        password=SECRET,
    )
    assert wrong_page["state"] == "new"


def test_lookup_without_a_user_name_is_unknown_for_many_credentials(
    server, vault
) -> None:
    _add(vault)
    category = vault.categories()[0]
    vault.add_credential(
        category.id,
        "Second",
        "key-round",
        url=SITE,
        username="eva",
        password="pw2",
    )
    client, conn = _paired(server)
    reply = client.ask(
        conn, id=1, type="lookup", origin=SITE, username="", password="x"
    )
    assert reply["state"] == "unknown"


def test_lookup_is_rate_limited_harder_than_the_rest(server, vault) -> None:
    _add(vault)
    client, conn = _paired(server)
    states = [
        client.ask(
            conn,
            id=i,
            type="lookup",
            origin=SITE,
            username="ana",
            password=f"guess{i}",
        )["state"]
        for i in range(bb.MAX_LOOKUPS_PER_MINUTE + 3)
    ]
    assert states[:3] == ["changed"] * 3
    assert states[-1] == "busy"
