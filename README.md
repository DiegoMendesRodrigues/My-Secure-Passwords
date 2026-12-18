<p align="center"><img src="https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white" alt="Python"> <img src="https://img.shields.io/badge/Qt-PySide6-41CD52?logo=qt&logoColor=white" alt="Qt"> <img src="https://img.shields.io/badge/SQLite-SQLAlchemy_2.0-003B57?logo=sqlite&logoColor=white" alt="SQLite"> <img src="https://img.shields.io/badge/AES--256--GCM-cryptography-0A66C2?logo=letsencrypt&logoColor=white" alt="AES--256--GCM"> <img src="https://img.shields.io/badge/Argon2id-argon2--cffi-6E40C9?logo=keepassxc&logoColor=white" alt="Argon2id"> <img src="https://img.shields.io/badge/SSH-paramiko-000000?logo=openssh&logoColor=white" alt="SSH"> <img src="https://img.shields.io/badge/PHP-8.3-777BB4?logo=php&logoColor=white" alt="PHP"> <img src="https://img.shields.io/badge/MySQL-web_service-4479A1?logo=mysql&logoColor=white" alt="MySQL"> <img src="https://img.shields.io/badge/pytest-tests-0A9EDC?logo=pytest&logoColor=white" alt="pytest"> <img src="https://img.shields.io/badge/ruff-lint-D7FF64?logo=ruff&logoColor=black" alt="ruff"> <img src="https://img.shields.io/badge/License-GPL--3.0-blue?logo=gnu&logoColor=white" alt="License"> <img src="https://img.shields.io/badge/Windows_11-|_Linux-0078D6?logo=windows&logoColor=white" alt="Windows_11"></p>

# My Secure Passwords

[Português (Brasil)](README.pt-BR.md)

A desktop password manager for Windows 11 and Linux. Credentials are kept
in an encrypted vault file that only your master password opens.

**Status: in development.** The packages (Windows MSIX and zip, Linux
archive, `.deb` and `.rpm`) are built by the *Release build* workflow of
GitHub Actions; see [INSTALL.md](INSTALL.md) to run it from the source code.
The Windows version has been submitted to the Microsoft Store and is in
certification.

## Firefox extension

<!-- Highlight: the second main part of the project. -->
**Use your vault in Firefox, without it ever leaving the app.** The extension
in [`src/my_secure_passwords_firefox`](src/my_secure_passwords_firefox):

- finds the login fields of the page and lists your accounts for that site
  (several accounts per site);
- fills the user name and the password (`Ctrl+Shift+L` or the icon);
- saves new logins and updates changed passwords, after you log in;
- generates passwords in the browser and fills the new-password fields;
- ties credentials to extra sites, or to one exact address.

It works with a local vault file or with the web service, because only the
desktop app opens the vault: the extension keeps no copy, makes no network
request of its own, and a browser is connected only after you compare a
six-digit code in the app. Every save, update and (by default) fill asks you
first. Details: [docs/BROWSER_EXTENSION.md](docs/BROWSER_EXTENSION.md);
download, build and test: [INSTALL.md](INSTALL.md#firefox-extension).

## Features

- Categories, with one level of subcategories.
- Credentials with name, description, URL, user name, password and one of
  120 icons.
- Six information types (access credentials, financial information,
  documents and personal identification, secure notes, licenses and
  subscriptions, IT infrastructure) with 34 credential structures, each
  with its own fields (cards, bank accounts, passports, SSH keys, API keys,
  recovery codes and more).
- Built-in SSH terminal: *Connect with SSH* on a credential of the *SSH keys*
  structure opens a terminal window and logs in (key or password), checking
  the host key
- SSH agent (off by default): serves the keys of your *SSH keys* credentials
  to `ssh` and `git` while the vault is open, asking before every use
- Firefox extension: fills logins, saves and updates credentials and
  generates passwords, with the vault staying in the app (see above)
- Leak check (Tools menu): compares the passwords with the Have I Been
  Pwned list sending only a 5-character hash prefix, after your approval,
  and saves the report in the vault to be read again later
- Security audit (Tools menu): weak, reused, old and expired passwords with
  an overall score from 0 to 100; nothing is saved.
- Auto-Type of the user name and password into another window (Windows and
  Linux X11), and protection against screen capture and memory reading.
- Up to 3 attachments of 3 MB per credential, encrypted like everything
  else; view, open and remove them.
- Optional expiry date (expired credentials show in red) and a trash with
  restore, delete for good and empty (*File > Trash*); every deletion asks
  for confirmation.
- Password generator (8 to 32 characters) and a strength score from 0 to 10.
- Copy buttons with a short confirmation; the clipboard is cleared after
  30 seconds and, on Windows, kept out of the clipboard history.
- The vault locks after 3 minutes without activity (`Ctrl+L` locks it now).
- Keyboard shortcuts (*Help > Keyboard shortcuts*), `Tab` to switch between
  categories and credentials, and minimizing sends the app to the system
  tray.
- Light and dark, following the operating system.
- English, Brazilian Portuguese, European Portuguese, Spanish, French and
  German, following the system language (or the one you choose).
- User manual in the six languages, with screenshots (*Help > User manual*,
  `F1`), with a table of contents and search.
- *File > Preferences*: light or dark theme, four colors (blue, green, red,
  dark gray), language and the master password; kept between runs.
- Search, sorting by any column and editable keyboard shortcuts.
- Import and export of credentials as CSV and XLSX (File menu). Exported
  files hold passwords in clear text, so the program asks you to confirm.
  Exports of KeePass, KeePassX, 1Password, LastPass and others can be
  imported too.
- Encrypted backup of the whole vault (`.mspbackup`), restored from the
  folder button of the first screen into a new vault file.

## Security

- AES-256-GCM encrypts each record; only identifiers, the record type, its
  parent, depth, version and update time are stored in clear.
- The master password is turned into a key with Argon2id and is never
  stored. **It cannot be recovered**: if you forget it, the vault is lost.
- The format is described in [docs/vault-format.md](docs/vault-format.md).

The project has not had an independent security audit. See the
[threat model](docs/THREAT_MODEL.md) for what is and is not protected and the
[privacy policy](PRIVACY_POLICY.md) for what leaves your computer (only the
optional web service and the optional leak check).

## Your vault file

The default is `Documents/My Secure Passwords/vault.msp`. The folder button
on the first screen opens another file or creates a new one. Use
*File > Back up the vault* for an encrypted backup.

## Importing from other programs

*File > Import credentials* reads CSV and XLSX, and the exports of KeePass
(1.x and 2.x XML, 1.x CSV), KeePassX, nPassword, 1Password (`.1pux` and
CSV), 1Password Pro, LastPass, Passphrase Keeper (HTML) and CodeWallet (TXT).
Any other CSV can be imported with the column mapping window.
The exports of this program carry two more columns, `Structure` and
`Details` (the fields of the structure as JSON); files without them are
still read, as web logins.

## Web service (remote storage)

The vault can live on a web service instead of a local file (folder button on
the first screen > *Use the web service*). The service, in
`src/my_secure_passwords_server`, is plain PHP 8.3 with MySQL and stores only
encrypted data: it never receives the master password or any key. Access needs
a random access token that the app keeps in the credential store of the
system and remembers between runs. A new vault needs an invite code from the
administrator, who issues it on a password-protected page (`new.php`, valid
for 48 hours, one use) or with `php bin/invite.php`; see
[docs/INSTALL-SERVER.md](docs/INSTALL-SERVER.md).
*File > Move the vault* copies a vault between a local file and the service,
checking the copy; the old local file is renamed, not deleted. The HTTP
interface is described in [docs/API.md](docs/API.md).

## Not yet available

The Microsoft Store page (the app is in certification), signed installers
and the extension on addons.mozilla.org (submission in progress).
The order of work is in
[docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) (Portuguese).

## Links and license

Website: <https://mysecurepasswords.aplicativoia.online/>
Contact: <support@mysecurepasswords.aplicativoia.online>

Please read the [Code of Conduct](CODE_OF_CONDUCT.md). Licensed under the
[GPL-3.0](LICENSE.md). Third-party components are listed
in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
