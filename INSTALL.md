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

### Packages (Release page)

Download the package for your distribution from the
[Releases](https://github.com/DiegoMendesRodrigues/My-Secure-Passwords/releases)
page. Both install the application in `/opt/my-secure-passwords`, add the
`my-secure-passwords` command and a menu entry, and bring the Qt libraries
they need.

- **Debian 12 or later, Ubuntu 22.04 or later, Linux Mint, MX Linux, Pop!_OS
  and Zorin OS:** `sudo apt install ./my-secure-passwords_0.1.0_amd64.deb`
- **Fedora:** `sudo dnf install ./my-secure-passwords-0.1.0-1.x86_64.rpm`
- Any other distribution: the `.tar.gz` archive has an `install.sh`
  (`./install.sh` for your user, `sudo ./install.sh --system` for everybody).

Each package is installed and started in a Debian 12, Ubuntu 22.04 or Fedora
container by the release build. Check the download against `SHA256SUMS.txt`.

### From the source code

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

What it does: [docs/BROWSER_EXTENSION.md](docs/BROWSER_EXTENSION.md). It needs
**Firefox 130 or later** and the desktop application (the extension does
nothing without it).

### 1. Get the extension

* **From addons.mozilla.org:** the submission is in progress; when it is
  approved the link will be in the README.
* **From this repository:** download the source (`git clone`, or *Code >
  Download ZIP*) and build it as in step 3. The *Release build* workflow of
  GitHub Actions makes the packages of the application, not the extension.
* **Unsigned versions only load temporarily** in the regular Firefox (until it
  is closed); permanent use needs the signed version from addons.mozilla.org,
  or Firefox Developer Edition / Nightly with
  `xpinstall.signatures.required` set to `false` in `about:config`.

### 2. Install the connection files and connect

1. Install and open the application, unlock your vault. In **Tools > Browser
   integration** switch the integration on and press **Install** (Windows: a
   key under `HKCU`; Linux: a file in `~/.mozilla/native-messaging-hosts`).
   Firefox from Snap or Flatpak reaches the application only through the
   desktop portal and may not work.
2. Load the extension: in Firefox open `about:debugging#/runtime/this-firefox`
   > *Load Temporary Add-on* and pick `src/my_secure_passwords_firefox/manifest.json`
   (or the ZIP made in step 3).
3. Click the extension icon, choose *Connect to the application*, compare the
   six-digit code with the one in the application and allow it there.
4. Open a page with a login form: the icon lists your accounts for the site.

### 3. Build the extension

You need Node.js (tested with version 24).

```bash
cd src/my_secure_passwords_firefox
npm install          # test and build tools only; nothing is shipped from here
npm run build        # makes dist/firefox/my_secure_passwords-<version>.zip
npm run lint         # web-ext lint: 0 errors, 0 warnings expected
```

The extension is plain JavaScript with no bundler: the ZIP holds the same
files as the folder. To try it in a clean Firefox profile while you edit:

```bash
npx web-ext run --source-dir . --firefox-profile <empty folder>
```

### 4. Test the extension

```bash
# JavaScript: forms and protocol (jsdom), from src/my_secure_passwords_firefox
npm test
# The JavaScript protocol against the Python server (project root, venv on)
python -m pytest tests/test_js_interop.py tests/test_browser_bridge.py tests/test_native_host.py
# A real, headless Firefox with the extension, a throw-away vault and a local
# page: pairs, lists, fills, updates, generates and saves (close the app first)
python scripts/firefox_e2e.py
```

`scripts/firefox_e2e.py` needs Firefox installed (set `FIREFOX` to its
`firefox.exe` if it is not in the default folder). It registers the connection
for the test and removes it at the end.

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
