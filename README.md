# My Secure Passwords

[Português (Brasil)](README.pt-BR.md)

A desktop password manager for Windows 11 and Linux. Credentials are kept
in an encrypted vault file that only your master password opens.

**Status: in development.** There are no installers yet; see
[INSTALL.md](INSTALL.md) to run it from the source code.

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
- English, Brazilian Portuguese and Spanish, following the system language.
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

The project has not had an independent security audit.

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
checking the copy; the old local file is renamed, not deleted.

## Not yet available

Installers and the Microsoft Store package.
The order of work is in
[docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) (Portuguese).

## Links and license

Website: <https://mysecurepasswords.aplicativoia.online/>
Contact: <support@mysecurepasswords.aplicativoia.online>

Licensed under the [GPL-3.0](LICENSE.md). Third-party components are listed
in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
