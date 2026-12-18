"""Take the screenshots for the Firefox add-on page (English).

Usage, from the project root, with the application closed::

    python scripts/make_amo_shots.py

The pictures (1280x800) go to ``build/amo``. They come from a real, headless
Firefox with the extension, a throw-away vault with made-up data and a local
test page, and from the real windows of the application. Nothing here is a
mock-up of the extension: the popup is the page of the extension itself.
"""

import base64
import json
import os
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
sys.path.insert(0, str(ROOT / "scripts"))

from firefox_e2e import EXTENSION, FIREFOX, Marionette  # noqa: E402

from my_secure_passwords.core import browser_bridge as bb  # noqa: E402
from my_secure_passwords.core import crypto  # noqa: E402
from my_secure_passwords.core.vault_service import VaultService  # noqa: E402
from my_secure_passwords.models.sqlite_repository import (  # noqa: E402
    SqliteRepository,
)
from my_secure_passwords.utils import (  # noqa: E402
    browser_channel,
    native_host_install,
)

OUT = ROOT / "build" / "amo"
WIDTH, HEIGHT = 1280, 800

STYLE = """<style>
body{margin:0;font:16px system-ui,sans-serif;background:#eef3f7;color:#13293d}
header{background:#13293d;color:#fff;padding:18px 48px;font-size:20px}
main{max-width:380px;margin:70px auto;background:#fff;padding:32px;
border-radius:8px;box-shadow:0 2px 12px #0002}
h1{margin:0 0 20px;font-size:24px}
label{display:block;margin:14px 0 4px;font-size:14px}
input{width:100%;box-sizing:border-box;padding:10px;font-size:16px;
border:1px solid #9bb;border-radius:4px}
button{margin-top:22px;width:100%;padding:11px;background:#006494;color:#fff;
border:0;border-radius:4px;font-size:16px}
</style>"""
LOGIN = f"""<!DOCTYPE html><html><head><title>Sign in</title>{STYLE}</head>
<body><header>Example Mail</header><main><h1>Sign in</h1>
<form action="/done" method="post">
<label for="user">Email</label>
<input id="user" name="username" autocomplete="username">
<label for="pass">Password</label>
<input id="pass" name="password" type="password">
<button type="submit">Sign in</button></form></main></body></html>""".encode()
SIGNUP = f"""<!DOCTYPE html><html><head><title>Create account</title>{STYLE}
</head><body><header>Example Mail</header><main><h1>Create your account</h1>
<form action="/done" method="post">
<label for="user">Email</label>
<input id="user" name="username" autocomplete="username">
<label for="pass">Password</label>
<input id="pass" name="password" type="password" autocomplete="new-password">
<label for="again">Repeat the password</label>
<input id="again" name="again" type="password" autocomplete="new-password">
<button type="submit">Create account</button></form></main></body></html>
""".encode()
DONE = f"""<!DOCTYPE html><html><head><title>Welcome</title>{STYLE}</head>
<body><header>Example Mail</header><main><h1>Welcome!</h1>
<p>Your account is ready.</p></main></body></html>""".encode()


class Handler(BaseHTTPRequestHandler):
    def _send(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        self._send(SIGNUP if self.path.startswith("/signup") else LOGIN)

    def do_POST(self):  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._send(DONE)

    def log_message(self, *args):
        pass


def png(reply: dict) -> bytes:
    return base64.b64decode(reply["value"])


def take_firefox_pictures() -> tuple[dict[str, bytes], dict]:
    """Drive Firefox and return the raw pictures and what the app saw."""
    work = Path(tempfile.mkdtemp(prefix="msp-amo-"))
    storage = SqliteRepository.create(work / "vault.db")
    vault = VaultService.create(
        storage,
        "correct horse battery staple",
        crypto.new_kdf_params(memory_kib=65536, time_cost=3),
    )
    web = HTTPServer(("127.0.0.1", 0), Handler)
    port = web.server_address[1]
    threading.Thread(target=web.serve_forever, daemon=True).start()
    category = vault.add_category("Mail", "mail")
    url = f"http://localhost:{port}/login"
    vault.add_credential(
        category.id,
        "Example Mail (personal)",
        "mail",
        url=url,
        username="ana@example.com",
        password="Pa55!word-demo-1",
    )
    vault.add_credential(
        category.id,
        "Example Mail (work)",
        "mail",
        url=url,
        username="ana.silva@work.example",
        password="Pa55!word-demo-2",
    )
    codes: list[str] = []
    asked: list[dict] = []
    server = bb.BridgeServer(
        Ed25519PrivateKey.generate(),
        bb.PairingRegistry(),
        bb.VaultBackend(
            service=lambda: vault,
            confirm=lambda kind, info: (
                asked.append(dict(info, kind=kind)) or True
            ),
        ),
        # The approval takes a while so that the code can be photographed.
        lambda name, code: codes.append(code) or time.sleep(9) or True,
    )
    channel = browser_channel.open_bridge_channel(server)
    channel.start()
    native_host_install.install(work / "host")
    shots: dict[str, bytes] = {}
    firefox = None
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
            env={**os.environ, "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS": "1"},
        )
        m = Marionette(2828)
        m.call("WebDriver:NewSession", capabilities={})
        m.call("WebDriver:SetWindowRect", width=WIDTH, height=HEIGHT + 120)
        m.call("Addon:Install", path=str(EXTENSION), temporary=True)
        m.call("Marionette:SetContext", value="chrome")
        uuids = m.call(
            "WebDriver:ExecuteScript",
            script="return Services.prefs.getStringPref("
            '"extensions.webextensions.uuids");',
            args=[],
        )["value"]
        uuid = json.loads(uuids)["msp@mysecurepasswords.aplicativoia.online"]
        m.call("Marionette:SetContext", value="content")
        base = f"http://localhost:{port}"
        m.call("WebDriver:Navigate", url=base + "/login")
        page = m.call("WebDriver:GetWindowHandle")["value"]
        popup = m.call("WebDriver:NewWindow", type="tab", focus=True)["handle"]
        m.call("WebDriver:SwitchToWindow", handle=popup)
        m.call(
            "WebDriver:Navigate",
            url=f"moz-extension://{uuid}/popup/popup.html",
        )
        time.sleep(1.5)
        tabs = m.script(
            "const done = arguments[arguments.length-1];"
            "window.browser.tabs.query({}).then("
            "t => done(t.map(x => [x.id, x.url])));"
        )
        tab_id = next(i for i, u in tabs if str(port) in (u or ""))
        popup_url = f"moz-extension://{uuid}/popup/popup.html?tab={tab_id}"

        def click(selector: str) -> None:
            m.script(
                f"document.querySelector('{selector}').click();"
                "arguments[arguments.length-1](1)"
            )

        def popup_picture(name: str) -> None:
            m.call("WebDriver:SwitchToWindow", handle=popup)
            element = m.call(
                "WebDriver:FindElement", using="css selector", value="body"
            )["value"]
            shots[name] = png(
                m.call(
                    "WebDriver:TakeScreenshot",
                    id=next(iter(element.values())),
                    full=False,
                    hash=False,
                    scroll=False,
                )
            )

        def page_picture(name: str) -> None:
            m.call("WebDriver:SwitchToWindow", handle=page)
            shots[name] = png(
                m.call("WebDriver:TakeScreenshot", full=False, hash=False)
            )

        def goto_page(path: str) -> None:
            m.call("WebDriver:SwitchToWindow", handle=page)
            m.call("WebDriver:Navigate", url=base + path)

        def open_popup() -> None:
            m.call("WebDriver:SwitchToWindow", handle=popup)
            m.call("WebDriver:Navigate", url=popup_url)
            time.sleep(2)

        def set_fields(**values: str) -> None:
            m.call("WebDriver:SwitchToWindow", handle=page)
            for field, value in values.items():
                m.script(
                    f"document.getElementById('{field}').value = {value!r};"
                    "arguments[arguments.length-1](1)"
                )

        def submit() -> None:
            element = m.call(
                "WebDriver:FindElement", using="css selector", value="button"
            )["value"]
            m.call("WebDriver:ElementClick", id=next(iter(element.values())))
            time.sleep(4)

        # 2. The pairing code, in the popup, while the app waits.
        open_popup()
        click("#pair")
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not codes:
            time.sleep(0.3)
        time.sleep(1)
        goto_page("/login")
        popup_picture("popup_code")
        page_picture("page_login")
        time.sleep(9)
        # 1. Two accounts for the site.
        open_popup()
        popup_picture("popup_list")
        # 3. A fill: the choice, and the filled form.
        click("li button")
        time.sleep(2.5)
        page_picture("page_filled")
        # 4. A changed password is offered as an update... and a new one as
        # a save: the offer in the popup after a sign up.
        goto_page("/signup")
        open_popup()
        click("#makePassword")
        time.sleep(1.5)
        click("#fillNew")
        time.sleep(1)
        popup_picture("popup_generated")
        page_picture("page_signup_filled")
        set_fields(user="ana.silva@example.com")
        submit()
        page_picture("page_after")
        open_popup()
        popup_picture("popup_save")
    finally:
        if firefox is not None:
            firefox.kill()
        channel.stop()
        native_host_install.uninstall(work / "host")
        web.shutdown()
        storage.close()
    return shots, {"code": codes[0] if codes else "", "asked": asked}


def build_pictures(shots: dict[str, bytes], seen: dict) -> None:
    """Join the Firefox pictures and the windows of the application."""
    os.environ["MSP_NO_PROTECTION"] = "1"
    # One pixel per pixel: the pictures are joined with Firefox ones.
    os.environ["QT_ENABLE_HIGHDPI_SCALING"] = "0"
    from PySide6.QtCore import QCoreApplication, QPointF, QRectF, QSettings
    from PySide6.QtGui import QColor, QImage, QPainter
    from PySide6.QtWidgets import QApplication, QMessageBox

    from my_secure_passwords.ui.browser_bridge_controller import (
        BrowserBridgeController,
    )
    from my_secure_passwords.ui.i18n import install_translators
    from my_secure_passwords.ui.preferences import Preferences
    from my_secure_passwords.ui.theme import apply_theme
    from my_secure_passwords.ui.views.browser_dialog import BrowserDialog

    app = QApplication.instance() or QApplication(sys.argv)
    install_translators(app, "en")
    apply_theme(app)
    app.setStyleSheet(app.styleSheet())
    settings = QSettings(
        str(Path(tempfile.mkdtemp()) / "shots.ini"), QSettings.Format.IniFormat
    )
    preferences = Preferences(settings)
    preferences.set_browser(True)
    OUT.mkdir(parents=True, exist_ok=True)

    def image(data: bytes) -> QImage:
        picture = QImage()
        picture.loadFromData(data)
        return picture

    def window_picture(widget) -> QImage:
        widget.show()
        widget.adjustSize()
        for _ in range(20):
            app.processEvents()
            time.sleep(0.05)
        picture = widget.grab().toImage()
        widget.close()
        return picture

    def question(method, *args) -> QImage:
        """Grab the real question box of the controller instead of waiting."""
        taken: list[QImage] = []

        def fake_exec(box) -> int:
            taken.append(window_picture(box))
            return 0

        original = QMessageBox.exec
        QMessageBox.exec = fake_exec
        try:
            method(*args)
        finally:
            QMessageBox.exec = original
        return taken[0]

    controller = BrowserBridgeController(
        lambda: object(), lambda: True, lambda: None
    )
    pairing_box = question(
        controller._ask_pairing_text_for_shot
        if hasattr(controller, "_ask_pairing_text_for_shot")
        else controller._question,
        QCoreApplication.translate(
            "BrowserBridgeController", 'Allow "{0}" to connect?'
        ).format("Firefox"),
        QCoreApplication.translate(
            "BrowserBridgeController",
            "Check that the browser shows this code: {0}\n\n"
            "If it does not, or you did not start this, choose Deny.",
        ).format(seen["code"]),
        QCoreApplication.translate("BrowserBridgeController", "Allow"),
    )
    fill = next((a for a in seen["asked"] if a["kind"] == "fill"), None)
    fill_box = question(
        controller._ask,
        "fill",
        {
            "name": fill["name"] if fill else "Example Mail (personal)",
            "username": fill["username"] if fill else "ana@example.com",
            "host": fill["host"] if fill else "localhost",
        },
    )
    save = next((a for a in seen["asked"] if a["kind"] == "save"), None)
    save_box = question(
        controller._ask,
        "save",
        {
            "name": save["name"] if save else "localhost",
            "username": save["username"] if save else "ana.silva@example.com",
            "host": save["host"] if save else "localhost",
        },
    )

    class FakeController:
        pairings_changed = controller.pairings_changed

        def pairings(self):
            now = time.time()
            return [
                bb.Pairing("a" * 32, "Firefox", b"", now - 86400 * 3),
                bb.Pairing("b" * 32, "Firefox (laptop)", b"", now - 86400),
            ]

        def revoke(self, identifier: str) -> None:
            pass

    original_installed = native_host_install.is_installed
    native_host_install.is_installed = lambda *a, **k: True
    try:
        dialog = BrowserDialog(
            preferences,
            FakeController(),
            Path(tempfile.mkdtemp()),
            lambda: None,
        )
        dialog.list.setCurrentRow(0)
        dialog_picture = window_picture(dialog)
    finally:
        native_host_install.is_installed = original_installed

    def canvas(background: QImage | None) -> QImage:
        out = QImage(WIDTH, HEIGHT, QImage.Format.Format_RGB32)
        out.fill(QColor("#dfe7ee"))
        if background is not None:
            painter = QPainter(out)
            painter.drawImage(0, 0, background.copy(0, 0, WIDTH, HEIGHT))
            painter.end()
        return out

    def place(
        out: QImage, picture: QImage, x: int, y: int, shadow: bool = True
    ) -> None:
        painter = QPainter(out)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if shadow:
            for grow, alpha in ((8, 8), (5, 12), (2, 18)):
                painter.setBrush(QColor(0, 0, 0, alpha))
                painter.setPen(QColor(0, 0, 0, 0))
                painter.drawRoundedRect(
                    QRectF(
                        x - grow,
                        y - grow + 4,
                        picture.width() + 2 * grow,
                        picture.height() + 2 * grow,
                    ),
                    6,
                    6,
                )
        painter.fillRect(
            x - 1,
            y - 1,
            picture.width() + 2,
            picture.height() + 2,
            QColor("#8a97a4"),
        )
        painter.drawImage(QPointF(x, y), picture)
        painter.end()

    def popup_card(name: str) -> QImage:
        """The popup on a white card with the padding of a panel."""
        picture = image(shots[name])
        card = QImage(
            picture.width() + 16,
            picture.height() + 16,
            QImage.Format.Format_RGB32,
        )
        card.fill(QColor("#ffffff"))
        painter = QPainter(card)
        painter.drawImage(8, 8, picture)
        painter.end()
        return card

    def save(name: str, out: QImage) -> None:
        path = OUT / name
        if not out.save(str(path), "PNG"):
            raise SystemExit(f"Could not write {path}")
        print(path)

    # 1. The accounts of the site.
    out = canvas(image(shots["page_login"]))
    place(out, popup_card("popup_list"), WIDTH - 360, 20)
    save("1-accounts-of-the-site.png", out)
    # 2. The pairing code in both places.
    out = canvas(image(shots["page_login"]))
    place(out, popup_card("popup_code"), WIDTH - 360, 20)
    place(out, pairing_box, 120, HEIGHT - pairing_box.height() - 80)
    save("2-pairing-code.png", out)
    # 3. The fill, with the confirmation of the application.
    out = canvas(image(shots["page_filled"]))
    place(
        out,
        fill_box,
        WIDTH - fill_box.width() - 90,
        HEIGHT - fill_box.height() - 80,
    )
    save("3-fill-with-confirmation.png", out)
    # 4. The offer to save, with the confirmation of the application.
    out = canvas(image(shots["page_after"]))
    place(out, popup_card("popup_save"), WIDTH - 360, 20)
    place(out, save_box, 120, HEIGHT - save_box.height() - 80)
    save("4-offer-to-save.png", out)
    # 5. The generator.
    out = canvas(image(shots["page_signup_filled"]))
    place(out, popup_card("popup_generated"), WIDTH - 360, 20)
    save("5-generated-password.png", out)
    # 6. The window of the application where the user controls it.
    out = canvas(None)
    place(
        out,
        dialog_picture,
        (WIDTH - dialog_picture.width()) // 2,
        (HEIGHT - dialog_picture.height()) // 2,
    )
    save("6-browser-integration-window.png", out)


def main() -> int:
    shots, seen = take_firefox_pictures()
    raw = OUT / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    for name, data in shots.items():
        (raw / f"{name}.png").write_bytes(data)
    build_pictures(shots, seen)
    return 0


if __name__ == "__main__":
    sys.exit(main())
