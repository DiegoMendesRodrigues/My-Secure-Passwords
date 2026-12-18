# PyInstaller spec: one folder (onedir, never onefile) with the application
# and the native messaging host of the browser extension. Run it through
# scripts/build_app.py.
import os
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_all

ROOT = Path(SPECPATH).parent
SRC = ROOT / "src"
NAME = "My Secure Passwords"
ICON = Path(os.environ.get("MSP_ICON", ""))

# Packages that load a compiled library by name, which the analysis misses.
extra_datas, extra_binaries, extra_hidden = [], [], []
for package in ("_argon2_cffi_bindings", "argon2", "zxcvbn"):
    datas, binaries, hidden = collect_all(package)
    extra_datas += datas
    extra_binaries += binaries
    extra_hidden += hidden

# Python 3.15 ships a shim for extension modules built for the stable ABI
# of free-threaded builds (abi3t); the analysis does not see it.
for shim in (Path(sys.base_prefix) / "abi3t-compat").glob("*.dll"):
    extra_binaries.append((str(shim), "."))

app = Analysis(
    [str(ROOT / "scripts" / "entry_app.py")],
    pathex=[str(SRC)],
    binaries=extra_binaries,
    datas=extra_datas + [
        (str(SRC / "my_secure_passwords" / "manual"),
         "my_secure_passwords/manual"),
        (str(ROOT / "LICENSE.md"), "."),
        (str(ROOT / "THIRD-PARTY-NOTICES.txt"), "."),
    ],
    hiddenimports=extra_hidden
    + ["keyring.backends.Windows", "keyring.backends.SecretService"],
    excludes=["tkinter", "pytest", "PyInstaller"],
)
host = Analysis(
    [str(ROOT / "scripts" / "entry_host.py")],
    pathex=[str(SRC)],
    excludes=[
        "PySide6", "shiboken6", "cryptography", "sqlalchemy", "paramiko",
        "tkinter", "pytest", "numpy", "openpyxl", "httpx",
    ],
)
app_pyz = PYZ(app.pure)
host_pyz = PYZ(host.pure)

app_exe = EXE(
    app_pyz,
    app.scripts,
    [],
    exclude_binaries=True,
    name=NAME,
    console=False,
    icon=str(ICON) if ICON.is_file() else None,
)
host_exe = EXE(
    host_pyz,
    host.scripts,
    [],
    exclude_binaries=True,
    name="msp-native-host",
    # Firefox talks to it through stdin and stdout.
    console=True,
)
COLLECT(
    app_exe, app.binaries, app.datas,
    host_exe, host.binaries, host.datas,
    name=NAME,
)
