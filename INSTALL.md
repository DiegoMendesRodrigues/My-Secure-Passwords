# Installing from the source code

[Português (Brasil)](INSTALL.pt-BR.md)

You need Git and Python 3.12 to 3.15.

## Windows 11 (PowerShell)

```powershell
git clone https://github.com/DiegoMendesRodrigues/My-Secure-Passwords.git
cd My-Secure-Passwords
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m my_secure_passwords
```

## Linux

```bash
git clone https://github.com/DiegoMendesRodrigues/My-Secure-Passwords.git
cd My-Secure-Passwords
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m my_secure_passwords
```

Qt may need system libraries (on Debian and Ubuntu, `libegl1`, `libgl1`,
`libxkbcommon-x11-0` and `libxcb-cursor0`). Automated tests run on Ubuntu
22.04; the interface has not yet been checked by hand on Linux.

Auto-Type needs an X11 session and the `xdotool` package (`sudo apt install
xdotool`); on Wayland it is turned off.

## Firefox extension

1. In the application open **Tools > Browser integration**, switch it on and
   install the connection files (Windows: a key under `HKCU`; Linux: a file
   in `~/.mozilla/native-messaging-hosts`). Firefox from Snap or Flatpak
   reaches the application only through the desktop portal and may not work.
2. Install the extension (`src/my_secure_passwords_firefox`; in development,
   `about:debugging` > *Load Temporary Add-on* > `manifest.json`).
3. Click its icon, choose *Connect to the application* and compare the
   six-digit code with the one in the application. Requires Firefox 130 or
   later.

## Building the packages

`python scripts/build_app.py` makes the application folder, then
`scripts/build_msix.py` (Windows) or `scripts/build_linux.py` (Linux) pack
it. See `docs/PACKAGING.md`.

## Development

| Task | Command (inside the virtual environment) |
|---|---|
| Tests | `python -m pytest` |
| Style | `ruff check .` and `ruff format --check .` |
| Rebuild icons and styles | `python scripts/build_resources.py` |
| Update translations | `python scripts/i18n.py` |
| Regenerate the app icon | `python scripts/make_app_icon.py` |

Commit `ui/resources_rc.py` after rebuilding the resources.

The tests of the web service (`src/my_secure_passwords_server`) run the PHP
code with SQLite; they need PHP 8.3 or newer with the `pdo_sqlite` extension
in the `PATH` and are skipped without it. To install the service itself, see
[docs/INSTALL-SERVER.md](docs/INSTALL-SERVER.md).
