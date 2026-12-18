"""Take the screenshots of the user manual, in one language.

Usage: ``python scripts/make_manual_shots.py LANGUAGE`` with LANGUAGE one of
``en``, ``pt_BR``, ``pt_PT``, ``es``, ``fr`` and ``de``. The images go to
``src/my_secure_passwords/manual/<LANGUAGE>``.

The shots come from a demo vault made in a temporary folder, with made-up
data, so no real credential is ever shown. The process protection is turned
off for the run (the screen capture block would hide the windows).
"""

import os
import re
import sys
import tempfile
import time
import uuid
from pathlib import Path

os.environ["MSP_NO_PROTECTION"] = "1"
# Render at twice the size: sharp pictures that the manual shows at half.
SCALE = 2
os.environ["QT_SCALE_FACTOR"] = str(SCALE)

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from PySide6.QtCore import QLocale, QPoint, QSettings  # noqa: E402
from PySide6.QtWidgets import QApplication, QMessageBox, QWidget  # noqa: E402

from my_secure_passwords.core import audit, breach, ssh_session  # noqa: E402
from my_secure_passwords.core.session import Session  # noqa: E402
from my_secure_passwords.core.vault_format import KdfParams  # noqa: E402
from my_secure_passwords.core.vault_service import VaultService  # noqa: E402
from my_secure_passwords.models.entities import Credential  # noqa: E402
from my_secure_passwords.models.sqlite_repository import (  # noqa: E402
    SqliteRepository,
)
from my_secure_passwords.ui.i18n import install_translators  # noqa: E402
from my_secure_passwords.ui.preferences import Preferences  # noqa: E402
from my_secure_passwords.ui.theme import apply_theme  # noqa: E402
from my_secure_passwords.ui.views.audit_dialog import AuditDialog  # noqa: E402
from my_secure_passwords.ui.views.breach_dialogs import (  # noqa: E402
    BreachHistoryDialog,
    BreachReportDialog,
)
from my_secure_passwords.ui.views.category_dialog import (  # noqa: E402
    CategoryDialog,
)
from my_secure_passwords.ui.views.credential_dialog import (  # noqa: E402
    CredentialDialog,
)
from my_secure_passwords.ui.views.generator_dialog import (  # noqa: E402
    GeneratorDialog,
)
from my_secure_passwords.ui.views.help_dialogs import (  # noqa: E402
    AboutDialog,
    ShortcutsDialog,
    UpdateNotice,
)
from my_secure_passwords.ui.views.import_dialog import (  # noqa: E402
    ImportMappingDialog,
)
from my_secure_passwords.ui.views.main_window import MainWindow  # noqa: E402
from my_secure_passwords.ui.views.password_dialog import (  # noqa: E402
    ChangePasswordDialog,
)
from my_secure_passwords.ui.views.preferences_dialog import (  # noqa: E402
    PreferencesDialog,
)
from my_secure_passwords.ui.views.remote_dialog import (  # noqa: E402
    ConnectDialog,
)
from my_secure_passwords.ui.views.ssh_terminal_window import (  # noqa: E402
    SshTerminalWindow,
)
from my_secure_passwords.ui.views.trash_dialog import TrashDialog  # noqa: E402
from my_secure_passwords.ui.views.unlock_dialog import UnlockDialog  # noqa: E402
from my_secure_passwords.utils.clipboard import SecretClipboard  # noqa: E402

# The demo data, by language: category names and credential names.
DEMO = {
    "en": {
        "personal": "Personal",
        "work": "Work",
        "mail": "E-mail",
        "bank": "Banking",
        "servers": "Servers",
        "webmail": "Webmail",
        "card": "Main credit card",
        "ssh": "Production server",
        "shop": "Online store",
        "bankacct": "Savings account",
        "gitlab": "Code repository",
    },
    "pt_BR": {
        "personal": "Pessoal",
        "work": "Trabalho",
        "mail": "E-mail",
        "bank": "Bancos",
        "servers": "Servidores",
        "webmail": "Webmail",
        "card": "Cartão de crédito principal",
        "ssh": "Servidor de produção",
        "shop": "Loja online",
        "bankacct": "Conta poupança",
        "gitlab": "Repositório de código",
    },
    "es": {
        "personal": "Personal",
        "work": "Trabajo",
        "mail": "Correo",
        "bank": "Bancos",
        "servers": "Servidores",
        "webmail": "Webmail",
        "card": "Tarjeta de crédito principal",
        "ssh": "Servidor de producción",
        "shop": "Tienda en línea",
        "bankacct": "Cuenta de ahorros",
        "gitlab": "Repositorio de código",
    },
    "pt_PT": {
        "personal": "Pessoal",
        "work": "Trabalho",
        "mail": "Correio eletrónico",
        "bank": "Bancos",
        "servers": "Servidores",
        "webmail": "Webmail",
        "card": "Cartão de crédito principal",
        "ssh": "Servidor de produção",
        "shop": "Loja online",
        "bankacct": "Conta poupança",
        "gitlab": "Repositório de código",
    },
    "fr": {
        "personal": "Personnel",
        "work": "Travail",
        "mail": "Messagerie",
        "bank": "Banques",
        "servers": "Serveurs",
        "webmail": "Webmail",
        "card": "Carte bancaire principale",
        "ssh": "Serveur de production",
        "shop": "Boutique en ligne",
        "bankacct": "Compte d'épargne",
        "gitlab": "Dépôt de code",
    },
    "de": {
        "personal": "Privat",
        "work": "Arbeit",
        "mail": "E-Mail",
        "bank": "Banken",
        "servers": "Server",
        "webmail": "Webmail",
        "card": "Haupt-Kreditkarte",
        "ssh": "Produktionsserver",
        "shop": "Online-Shop",
        "bankacct": "Sparkonto",
        "gitlab": "Code-Repository",
    },
}


class Shooter:
    """Save widgets as small images."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)
        self.count = 0
        self.sizes: dict[str, int] = {}

    def save(self, widget: QWidget, name: str) -> None:
        """Save a widget (a window, dialog or menu) as ``name``.png."""
        QApplication.processEvents()
        image = widget.grab().toImage()
        ratio = image.devicePixelRatio() or 1.0
        image.setDevicePixelRatio(1.0)
        path = self.folder / f"{name}.png"
        image.save(str(path), "PNG", 0)
        self.sizes[name] = round(image.width() / ratio)
        self.count += 1
        print(f"  {name}: {image.width()}x{image.height()}")


REPLIES = {
    "uname -a": (
        "Linux server 6.8.0-52-generic #53-Ubuntu SMP x86_64 GNU/Linux"
    ),
    "uptime": " 10:42:07 up 41 days,  3:12,  1 user,  load average: 0.08",
}


def fake_shell(channel, log) -> None:
    """Play a small, believable remote shell for the screenshot."""
    channel.send(b"Welcome to Ubuntu 24.04 LTS\r\n\r\ndeploy@server:~$ ")
    buffer = b""
    while True:
        data = channel.recv(1024)
        if not data:
            break
        for byte in data:
            if byte == 13:
                line = buffer.decode()
                buffer = b""
                reply = REPLIES.get(line, "")
                channel.send(
                    b"\r\n"
                    + (reply + "\r\n" if reply else "").encode()
                    + b"deploy@server:~$ "
                )
            else:
                buffer += bytes([byte])
                channel.send(bytes([byte]))


def pump(seconds: float = 0.1) -> None:
    end = time.time() + seconds
    while time.time() < end:
        QApplication.processEvents()
        time.sleep(0.01)


def build_vault(folder: Path, language: str) -> VaultService:
    names = DEMO[language]
    kdf = KdfParams(
        salt=bytes(16), memory_kib=65536, time_cost=3, parallelism=1
    )
    service = VaultService.create(
        SqliteRepository.create(folder / "vault.msp"), "demo-master-pass", kdf
    )
    personal = service.add_category(names["personal"], "user")
    work = service.add_category(names["work"], "briefcase")
    mail = service.add_category(names["mail"], "mail", personal.id)
    bank = service.add_category(names["bank"], "landmark", personal.id)
    servers = service.add_category(names["servers"], "server", work.id)
    service.add_credential(
        mail.id,
        names["webmail"],
        "mail",
        url="https://mail.example.com",
        username="ana.silva",
        password="Rk7!vQ2#mZp9xLw",
        description="",
    )
    service.add_credential(
        personal.id,
        names["shop"],
        "shopping-cart",
        url="https://shop.example.com",
        username="ana@example.com",
        password="123456",
    )
    service.add_credential(
        bank.id,
        names["card"],
        "credit-card",
        kind="card",
        fields={
            "holder": "ANA SILVA",
            "number": "4111 1111 1111 1111",
            "expiry": "08/29",
            "cvv": "123",
            "bank": "Example Bank",
        },
    )
    service.add_credential(
        bank.id,
        names["bankacct"],
        "landmark",
        username="ana",
        password="Rk7!vQ2#mZp9xLw",
        kind="web_login",
        url="https://bank.example.com",
    )
    service.add_credential(
        servers.id,
        names["ssh"],
        "terminal",
        username="deploy",
        password="",
        kind="ssh_key",
        fields={"host": "203.0.113.10", "port": "22"},
    )
    service.add_credential(
        servers.id,
        names["gitlab"],
        "code",
        url="https://git.example.com",
        username="ana",
        password="Tg4$nB8@kYe2cWu",
    )
    old = service.add_credential(
        work.id, "Intranet", "building", username="ana", password="admin"
    )
    service.trash_credential(old)
    return service


def main() -> None:
    language = sys.argv[1] if len(sys.argv) > 1 else "en"
    if language not in DEMO:
        raise SystemExit("language must be one of " + ", ".join(DEMO))
    out = ROOT / "src" / "my_secure_passwords" / "manual" / language
    app = QApplication([])
    QLocale.setDefault(QLocale(language))
    install_translators(app, language)
    apply_theme(app)
    folder = Path(tempfile.mkdtemp())
    shooter = Shooter(out)
    settings = QSettings(str(folder / "s.ini"), QSettings.Format.IniFormat)
    preferences = Preferences(settings)
    service = build_vault(folder, language)
    names = DEMO[language]
    clipboard = SecretClipboard()

    # Modal message boxes are saved instead of waiting for a click.
    pending: list[str] = []

    def fake_exec(self: QMessageBox) -> int:
        name = pending.pop(0) if pending else ""
        if name:
            shooter.save(self, name)
        if name.startswith("ssh_host_key"):
            return int(QMessageBox.StandardButton.Yes)
        return int(QMessageBox.StandardButton.No)

    QMessageBox.exec = fake_exec

    print(f"Language {language}")
    # 1. Unlock and create.
    new_path = folder / "new.msp"
    dialog = UnlockDialog(
        new_path, settings=settings, kdf=KdfParams(bytes(16), 65536, 3, 1)
    )
    dialog.show()
    dialog.password.setText("Pm7!vQ2#mZp9xLw")
    dialog.repeat.setText("Pm7!vQ2#mZp9xLw")
    pump()
    shooter.save(dialog, "create_vault")
    dialog.close()
    dialog = UnlockDialog(
        folder / "vault.msp",
        settings=settings,
        kdf=KdfParams(bytes(16), 65536, 3, 1),
    )
    dialog.show()
    pump()
    shooter.save(dialog, "unlock")
    dialog.close()

    # 2. Main window.
    session = Session(service)
    window = MainWindow(session, clipboard, preferences=preferences)
    window.resize(980, 500)
    window.show()
    window.activateWindow()
    pump(0.3)
    items = window.category_tree
    top = items.topLevelItem(0)
    items.setCurrentItem(top.child(0))
    pump()
    window.credential_list.setCurrentItem(
        window.credential_list.topLevelItem(0)
    )
    window.credential_list.setColumnWidth(1, 230)
    window.credential_list.setFocus()
    pump()
    shooter.save(window, "main")
    for menu_name, shot in (
        ("file_menu", "menu_file"),
        ("tools_menu", "menu_tools"),
        ("help_menu", "menu_help"),
    ):
        menu = getattr(window, menu_name)
        menu.popup(window.mapToGlobal(QPoint(20, 30)))
        pump()
        shooter.save(menu, shot)
        menu.close()
    menu = window.credential_menu()
    menu.popup(window.mapToGlobal(QPoint(300, 200)))
    pump()
    shooter.save(menu, "menu_credential")
    menu.close()
    menu = window.category_menu()
    if menu is not None:
        menu.popup(window.mapToGlobal(QPoint(60, 200)))
        pump()
        shooter.save(menu, "menu_category")
        menu.close()
    labels = window._category_labels()

    # 3. Dialogs.
    category = service.categories()[0]
    cdialog = CategoryDialog(
        category,
        [c for c in service.categories() if c.parent_id is None],
        True,
    )
    cdialog.show()
    shooter.save(cdialog, "category")
    cdialog.close()

    first = next(
        c for c in service.all_credentials() if c.name == names["webmail"]
    )
    form = CredentialDialog(first, labels, None, clipboard=clipboard)
    form.show()
    pump(0.2)
    shooter.save(form, "credential_web")
    form.close()
    card = next(
        c for c in service.all_credentials() if c.name == names["card"]
    )
    form = CredentialDialog(card, labels, None, clipboard=clipboard)
    form.show()
    pump(0.2)
    shooter.save(form, "credential_card")
    form.close()
    ssh = next(c for c in service.all_credentials() if c.name == names["ssh"])
    form = CredentialDialog(ssh, labels, None, clipboard=clipboard)
    form.show()
    pump(0.2)
    shooter.save(form, "credential_ssh")
    form.close()
    blank = Credential(uuid.uuid4(), service.categories()[0].id, "", "key")
    form = CredentialDialog(blank, labels, None, clipboard=clipboard)
    form.show()
    form.info_type.setCurrentIndex(1)
    pump(0.2)
    shooter.save(form, "credential_new")
    form.close()

    gen = GeneratorDialog()
    gen.show()
    pump(0.2)
    shooter.save(gen, "generator")
    gen.close()

    trash = TrashDialog(service)
    trash.show()
    pump(0.2)
    shooter.save(trash, "trash")
    trash.close()

    report = audit.audit(service.all_credentials())
    audit_dialog = AuditDialog(report)
    audit_dialog.show()
    pump(0.2)
    shooter.save(audit_dialog, "audit")
    audit_dialog.close()

    def fake_pwned(prefix: str) -> str:
        import hashlib

        lines = []
        for credential in service.all_credentials():
            digest = (
                hashlib.sha1(
                    credential.password.encode(), usedforsecurity=False
                )
                .hexdigest()
                .upper()
            )
            if credential.password == "123456" and digest.startswith(prefix):
                lines.append(f"{digest[5:]}:9545824")
        return "\n".join(lines)

    result = breach.check(service.all_credentials(), fake_pwned)
    service.save_report(breach.REPORT_KIND, result.to_data())
    pending.append("breach_confirm")
    report_dialog = BreachReportDialog(
        result, service.reports(breach.REPORT_KIND)[0].created_at
    )
    report_dialog.show()
    pump(0.2)
    shooter.save(report_dialog, "breach_report")
    report_dialog.close()
    pending.clear()
    history = BreachHistoryDialog(service)
    history.show()
    pump(0.2)
    shooter.save(history, "breach_history")
    history.close()

    header = ["Title", "Login", "Pass", "Web site"]
    mapping = ImportMappingDialog(
        header,
        ["Webmail", "ana", "secret", "https://mail.example.com"],
        [(c.id, c.name) for c in service.categories()],
    )
    mapping.show()
    pump(0.2)
    shooter.save(mapping, "import_mapping")
    mapping.close()

    prefs = PreferencesDialog(preferences)
    prefs.show()
    pump(0.2)
    shooter.save(prefs, "preferences")
    prefs.close()
    shortcuts = ShortcutsDialog()
    shortcuts.show()
    pump(0.2)
    shooter.save(shortcuts, "shortcuts")
    shortcuts.close()
    about = AboutDialog()
    about.show()
    pump(0.2)
    shooter.save(about, "about")
    about.close()
    for newer, name in ((False, "update_current"), (True, "update_newer")):
        notice = UpdateNotice(newer)
        notice.show()
        pump(0.2)
        shooter.save(notice, name)
        notice.close()
    password = ChangePasswordDialog()
    password.show()
    pump(0.2)
    shooter.save(password, "change_password")
    password.close()
    connect = ConnectDialog(url="https://vault.example.com")
    connect.show()
    pump(0.2)
    shooter.save(connect, "web_service")
    connect.close()

    # 4. SSH: the agent question, the host key question and the terminal.
    from tests import ssh_server

    ssh_server._shell = fake_shell
    port, _log, sock, _key = ssh_server.start()
    ssh_credential = Credential(
        uuid.uuid4(),
        service.categories()[0].id,
        names["ssh"],
        "terminal",
        username="tester",
        password="secret",
        kind="ssh_key",
        fields={"host": "127.0.0.1", "port": str(port)},
    )
    target = ssh_session.target_for(ssh_credential)
    terminal = SshTerminalWindow(
        target, ssh_credential, ssh_session.KnownHosts(folder / "kh.json")
    )
    terminal.resize(760, 360)
    terminal.show()
    pending.append("ssh_host_key")
    terminal.start()
    pump(3)
    for command in ("uname -a", "uptime"):
        for char in command:
            terminal.terminal.typed.emit(char.encode())
            pump(0.02)
        terminal.terminal.typed.emit(b"\r")
        pump(0.6)
    shooter.save(terminal, "ssh_terminal")
    terminal.shutdown()
    terminal.close()
    sock.close()

    from my_secure_passwords.core import ssh_agent
    from my_secure_passwords.ui.ssh_agent_controller import SshAgentController

    controller = SshAgentController(lambda: [], lambda: 5)
    from cryptography.hazmat.primitives.asymmetric import ed25519

    demo_key = ssh_agent.AgentKey(
        uuid.uuid4(),
        names["ssh"],
        "ssh-ed25519",
        b"\x00\x00\x00\x0bssh-ed25519" + bytes(range(36)),
        ed25519.Ed25519PrivateKey.generate(),
    )
    pending.append("ssh_agent_question")
    controller.ask_user(demo_key, "ssh.exe")
    window.close()
    page = out / "index.html"
    if page.is_file():
        text = page.read_text(encoding="utf-8")
        text = re.sub(r' width="\d+"', "", text)
        for name, width in shooter.sizes.items():
            text = text.replace(
                f'<img src="{name}.png"',
                f'<img src="{name}.png" width="{width}"',
            )
        page.write_text(text, encoding="utf-8", newline="\n")
    print(f"{shooter.count} images in {out}")


if __name__ == "__main__":
    main()
