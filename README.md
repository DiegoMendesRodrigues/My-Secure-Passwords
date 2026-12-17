# My Secure Passwords

[Português (Brasil)](README.pt-BR.md)

A desktop password manager for Windows 11 and Linux. Credentials are kept
in an encrypted vault file that only your master password opens.

**Status: in development.** There are no installers yet; see
[INSTALL.md](INSTALL.md) to run it from the source code.

## Features

- Categories, with one level of subcategories.
- Credentials with name, description, URL, user name, password and one of
  81 icons.
- Password generator (8 to 32 characters) and a strength score from 0 to 10.
- Copy buttons with a short confirmation; the clipboard is cleared after
  30 seconds and, on Windows, kept out of the clipboard history.
- The vault locks after 3 minutes without activity (`Ctrl+L` locks it now).
- Light and dark, following the operating system.
- English, Brazilian Portuguese and Spanish, following the system language.
- Import and export of credentials as CSV and XLSX (File menu). Exported
  files hold passwords in clear text, so the program asks you to confirm.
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

## Not yet available

The web service and remote storage, installers and the Microsoft Store
package.
The order of work is in
[docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) (Portuguese).

## Links and license

Website: <https://mysecurepasswords.aplicativoia.online/>
Contact: <support@mysecurepasswords.aplicativoia.online>

Licensed under the [GPL-3.0](LICENSE.md). Third-party components are listed
in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
