"""Try the Firefox extension against the real bridge, in a real Firefox.

Starts a throw-away vault with one credential, the bridge on the real
channel, a local login page, the native host registration (the real name,
removed at the end) and a headless Firefox with a temporary profile that
loads the extension. Marionette (the remote protocol of Firefox) drives the
popup page the way a user would: connect, approve the pairing code, choose
the account and see the fields filled.

Run it from the project root with the application closed:
``.venv\\Scripts\\python scripts/firefox_e2e.py``
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from my_secure_passwords.core import browser_bridge as bb  # noqa: E402
from my_secure_passwords.core import crypto  # noqa: E402
from my_secure_passwords.core.vault_service import VaultService  # noqa: E402
from my_secure_passwords.models.sqlite_repository import SqliteRepository  # noqa: E402
from my_secure_passwords.utils import (  # noqa: E402
    browser_channel,
    native_host_install,
)

EXTENSION = ROOT / "src" / "my_secure_passwords_firefox"
FIREFOX = Path(
    os.environ.get("FIREFOX", r"C:\Program Files\Mozilla Firefox\firefox.exe")
)
PAGE = b"""<!DOCTYPE html><html><body>
<form id="f" action="/x" method="post">
<input id="user" name="username" autocomplete="username">
<input id="pass" name="password" type="password">
<button type="submit">Sign in</button></form></body></html>"""
SIGNUP = b"""<!DOCTYPE html><html><body>
<form id="f" action="/x" method="post">
<input id="user" name="username" autocomplete="username">
<input id="pass" name="password" type="password">
<input id="again" name="again" type="password">
<button type="submit">Create account</button></form></body></html>"""
WELCOME = b"<!DOCTYPE html><html><body><p>Welcome</p></body></html>"
SECRET = "x7#Qp!2vLm$9Rt&Wz4Nb^Kd"


class Handler(BaseHTTPRequestHandler):
    def _send(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        self._send(SIGNUP if self.path.startswith("/signup") else PAGE)

    def do_POST(self):  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._send(WELCOME)

    def log_message(self, *args):
        pass


class Marionette:
    """The smallest client of the Marionette protocol that this needs."""

    def __init__(self, port: int) -> None:
        for _ in range(100):
            try:
                self.sock = socket.create_connection(("127.0.0.1", port))
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("Marionette did not start")
        self.buffer = b""
        self.counter = 0
        self._read()  # the greeting

    def _read(self):
        while b":" not in self.buffer:
            self.buffer += self.sock.recv(65536)
        size, rest = self.buffer.split(b":", 1)
        size = int(size)
        while len(rest) < size:
            rest += self.sock.recv(65536)
        self.buffer = rest[size:]
        return json.loads(rest[:size])

    def call(self, name: str, **params):
        self.counter += 1
        body = json.dumps([0, self.counter, name, params]).encode()
        self.sock.sendall(str(len(body)).encode() + b":" + body)
        while True:
            message = self._read()
            if message[0] == 1 and message[1] == self.counter:
                if message[2]:
                    raise RuntimeError(f"{name}: {message[2]}")
                return message[3]

    def script(self, code: str, *args):
        return self.call(
            "WebDriver:ExecuteAsyncScript", script=code, args=list(args)
        )["value"]


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="msp-e2e-"))
    storage = SqliteRepository.create(work / "vault.db")
    vault = VaultService.create(
        storage,
        "correct horse battery staple",
        crypto.new_kdf_params(memory_kib=65536, time_cost=3),
    )
    web = HTTPServer(("127.0.0.1", 0), Handler)
    port = web.server_address[1]
    threading.Thread(target=web.serve_forever, daemon=True).start()
    category = vault.add_category("Web", "folder")
    vault.add_credential(
        category.id,
        "Test login",
        "key-round",
        url=f"http://localhost:{port}/login",
        username="ana",
        password=SECRET,
    )
    codes: list[str] = []
    asked: list[str] = []
    server = bb.BridgeServer(
        Ed25519PrivateKey.generate(),
        bb.PairingRegistry(),
        bb.VaultBackend(
            service=lambda: vault,
            confirm=lambda kind, info: asked.append(kind) or True,
        ),
        lambda name, code: codes.append(code) or time.sleep(3) or True,
    )
    channel = browser_channel.open_bridge_channel(server)
    channel.start()
    native_host_install.install(work / "host")
    firefox = None
    failed = []
    try:
        profile = work / "profile"
        profile.mkdir()
        (profile / "user.js").write_text(
            'user_pref("marionette.port", 2828);\n'
            'user_pref("xpinstall.signatures.required", false);\n'
            'user_pref("extensions.autoDisableScopes", 0);\n'
            'user_pref("browser.shell.checkDefaultBrowser", false);\n'
            'user_pref("intl.locale.requested", "en-US");\n'
        )
        firefox = subprocess.Popen(
            [
                str(FIREFOX),
                "-headless",
                "-marionette",
                "-no-remote",
                "-profile",
                str(profile),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            # Only this private test instance gets system access, to read
            # the address of the extension.
            env={**os.environ, "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS": "1"},
        )
        m = Marionette(2828)
        m.call("WebDriver:NewSession", capabilities={})
        m.call("Addon:Install", path=str(EXTENSION), temporary=True)
        m.call("Marionette:SetContext", value="chrome")
        uuids = m.call(
            "WebDriver:ExecuteScript",
            script=(
                "return Services.prefs.getStringPref("
                '"extensions.webextensions.uuids");'
            ),
            args=[],
        )["value"]
        uuid = json.loads(uuids)["msp@mysecurepasswords.aplicativoia.online"]
        m.call("Marionette:SetContext", value="content")
        login = f"http://localhost:{port}/login"
        m.call("WebDriver:Navigate", url=login)
        # The popup page, opened as a tab; it works on the login tab.
        login_handle = m.call("WebDriver:GetWindowHandle")["value"]
        popup_handle = m.call("WebDriver:NewWindow", type="tab", focus=True)[
            "handle"
        ]
        m.call("WebDriver:SwitchToWindow", handle=popup_handle)
        m.call(
            "WebDriver:Navigate",
            url=f"moz-extension://{uuid}/popup/popup.html",
        )
        time.sleep(1.5)
        tabs = m.script(
            "const done = arguments[arguments.length-1];"
            "window.browser.tabs.query({}).then("
            "t => done(t.map(x => [x.id, x.url])), e => done(String(e)));"
        )
        tab_id = next(i for i, u in tabs if str(port) in (u or ""))
        m.call(
            "WebDriver:Navigate",
            url=f"moz-extension://{uuid}/popup/popup.html?tab={tab_id}",
        )
        time.sleep(1.5)

        def text():
            return m.script(
                "arguments[arguments.length-1](document.body.innerText)"
            )

        def click(selector):
            m.script(
                f"document.querySelector('{selector}').click();"
                "arguments[arguments.length-1](1)"
            )

        def expect(label, condition):
            print(("ok   " if condition else "FAIL ") + label)
            if not condition:
                failed.append(label)

        first = text()
        expect("starts unpaired", "Connect this browser" in first)
        click("#pair")
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not codes:
            time.sleep(0.3)
        expect("the application saw a pairing code", bool(codes))
        time.sleep(0.5)
        shown = text()
        expect(
            "the popup shows the same code", bool(codes) and codes[0] in shown
        )
        time.sleep(4)  # the approval takes a moment in this harness
        # Reload the popup: now paired and ready.
        m.call(
            "WebDriver:Navigate",
            url=f"moz-extension://{uuid}/popup/popup.html?tab={tab_id}",
        )
        time.sleep(2)
        listing = text()
        expect(
            "lists the matching credential",
            "Test login" in listing and "ana" in listing,
        )
        click("li button")
        time.sleep(2)
        m.call("WebDriver:SwitchToWindow", handle=login_handle)
        values = m.script(
            "arguments[arguments.length-1]("
            "[document.getElementById('user').value,"
            " document.getElementById('pass').value])"
        )
        expect("the login form was filled", values == ["ana", SECRET])
        expect("the application confirmed the fill", "fill" in asked)

        def on_page(path):
            m.call("WebDriver:SwitchToWindow", handle=login_handle)
            m.call("WebDriver:Navigate", url=f"http://localhost:{port}{path}")

        def on_popup():
            m.call("WebDriver:SwitchToWindow", handle=popup_handle)
            m.call(
                "WebDriver:Navigate",
                url=f"moz-extension://{uuid}/popup/popup.html?tab={tab_id}",
            )
            time.sleep(2)

        def set_fields(**values):
            for field, value in values.items():
                m.script(
                    f"document.getElementById('{field}').value = {value!r};"
                    "arguments[arguments.length-1](1)"
                )

        def press_submit():
            element = m.call(
                "WebDriver:FindElement", using="css selector", value="button"
            )["value"]
            m.call(
                "WebDriver:ElementClick",
                id=next(iter(element.values())),
            )
            time.sleep(4)

        def stored(username):
            return [
                c for c in vault.all_credentials() if c.username == username
            ]

        # A changed password on a known login is offered as an update.
        on_page("/login")
        set_fields(user="ana", **{"pass": "Changed#1-password"})
        press_submit()
        on_popup()
        expect(
            "offers to update the changed password",
            "Update the password" in text(),
        )
        click("#accept")
        time.sleep(2)
        expect(
            "the vault has the new password",
            [c.password for c in stored("ana")] == ["Changed#1-password"],
        )
        expect(
            "the update was confirmed in the application", "update" in asked
        )

        # A generated password, a new account, saved after it is sent.
        on_page("/signup")
        on_popup()
        click("#makePassword")
        time.sleep(1.5)
        generated = m.script(
            "arguments[arguments.length-1]("
            "document.getElementById('generatedPassword').value)"
        )
        expect(
            "a password of 20 characters was generated", len(generated) == 20
        )
        click("#fillNew")
        time.sleep(1)
        expect("the new password was filled", "Password filled in" in text())
        on_page(
            "/signup"
        )  # the page forgets nothing the user typed? reload clears it
        on_popup()
        click("#makePassword")
        time.sleep(1.5)
        generated = m.script(
            "arguments[arguments.length-1]("
            "document.getElementById('generatedPassword').value)"
        )
        click("#fillNew")
        time.sleep(1)
        m.call("WebDriver:SwitchToWindow", handle=login_handle)
        filled = m.script(
            "arguments[arguments.length-1]("
            "[document.getElementById('pass').value,"
            " document.getElementById('again').value])"
        )
        expect(
            "both new password fields were filled",
            filled == [generated, generated],
        )
        set_fields(user="newuser")
        press_submit()
        on_popup()
        expect(
            "offers to save the new login", "Save the login newuser" in text()
        )
        click("#accept")
        time.sleep(2)
        saved = stored("newuser")
        expect(
            "the new login is in the vault with the generated password",
            [c.password for c in saved] == [generated],
        )
        expect("the save was confirmed in the application", "save" in asked)
    finally:
        if firefox is not None:
            firefox.kill()
        channel.stop()
        native_host_install.uninstall(work / "host")
        web.shutdown()
        storage.close()
    print("FAILED" if failed else "PASSED")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
