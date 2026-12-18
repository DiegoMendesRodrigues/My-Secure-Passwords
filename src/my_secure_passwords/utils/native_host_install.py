"""Register the native messaging host with Firefox (no GUI).

Firefox finds the host through a JSON manifest. On Windows the manifest is
a file of our own (outside any MSIX package, which cannot write where
Firefox looks) and the key ``HKCU\\Software\\Mozilla\\NativeMessagingHosts\\
<name>`` points to it. On Linux the manifest goes into
``~/.mozilla/native-messaging-hosts``. Only this extension may start the
host (``allowed_extensions``).
"""

import contextlib
import json
import os
import shlex
import stat
import sys
from pathlib import Path

from my_secure_passwords.native_host import EXTENSION_ID, HOST_NAME

REGISTRY_PATH = r"Software\Mozilla\NativeMessagingHosts"
DESCRIPTION = "My Secure Passwords"


class InstallError(OSError):
    """The integration could not be installed or removed."""


def manifest(host_path: str) -> dict:
    """Return the manifest for a host program."""
    return {
        "name": HOST_NAME,
        "description": DESCRIPTION,
        "path": host_path,
        "type": "stdio",
        "allowed_extensions": [EXTENSION_ID],
    }


def linux_manifest_path(name: str = HOST_NAME) -> Path:
    """Return where Firefox reads the manifest on Linux."""
    return Path.home() / ".mozilla" / "native-messaging-hosts" / f"{name}.json"


def host_program(folder: Path) -> Path:
    """Return the program Firefox starts, creating a launcher if needed.

    A packaged build has ``msp-native-host`` next to the application. A
    development checkout gets a small launcher for the current Python.
    """
    suffix = ".exe" if sys.platform == "win32" else ""
    if getattr(sys, "frozen", False):
        packaged = Path(sys.executable).parent / f"msp-native-host{suffix}"
        if packaged.is_file():
            return packaged
    folder.mkdir(parents=True, exist_ok=True)
    python = sys.executable
    if sys.platform == "win32":
        launcher = folder / "msp-native-host.cmd"
        launcher.write_text(
            f'@echo off\r\n"{python}" -m my_secure_passwords.native_host\r\n',
            encoding="utf-8",
        )
    else:
        launcher = folder / "msp-native-host.sh"
        launcher.write_text(
            "#!/bin/sh\n"
            f"exec {shlex.quote(python)} -m my_secure_passwords.native_host\n",
            encoding="utf-8",
        )
        launcher.chmod(launcher.stat().st_mode | stat.S_IXUSR)
    return launcher


def install(
    folder: Path, host: Path | None = None, name: str = HOST_NAME
) -> Path:
    """Register the host and return the manifest path.

    Args:
        folder: Where the application keeps the files of the integration
            (not inside an MSIX package).
        host: The host program; default is :func:`host_program`.
        name: The host name, for the tests.
    """
    try:
        program = host or host_program(folder)
        document = manifest(str(program))
        document["name"] = name
        text = json.dumps(document, indent=2)
        if sys.platform == "win32":
            folder.mkdir(parents=True, exist_ok=True)
            path = folder / f"{name}.json"
            path.write_text(text, encoding="utf-8")
            _write_key(name, str(path))
        else:
            path = linux_manifest_path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            path.chmod(0o600)
        return path
    except OSError as error:
        raise InstallError(str(error)) from error


def uninstall(folder: Path, name: str = HOST_NAME) -> None:
    """Remove the registration and the files made by :func:`install`."""
    try:
        if sys.platform == "win32":
            _delete_key(name)
            for item in (
                folder / f"{name}.json",
                folder / "msp-native-host.cmd",
            ):
                with contextlib.suppress(FileNotFoundError):
                    item.unlink()
        else:
            for item in (
                linux_manifest_path(name),
                folder / "msp-native-host.sh",
            ):
                with contextlib.suppress(FileNotFoundError):
                    item.unlink()
    except OSError as error:
        raise InstallError(str(error)) from error


def is_installed(name: str = HOST_NAME) -> bool:
    """Tell whether Firefox can find the host and the manifest is ours."""
    try:
        if sys.platform == "win32":
            location = _read_key(name)
            path = Path(location) if location else None
        else:
            path = linux_manifest_path(name)
        if path is None or not path.is_file():
            return False
        document = json.loads(path.read_text(encoding="utf-8"))
        return document.get("allowed_extensions") == [
            EXTENSION_ID
        ] and os.path.isfile(document.get("path", ""))
    except (OSError, ValueError):
        return False


def _write_key(name: str, manifest_path: str) -> None:
    import winreg

    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER,
        f"{REGISTRY_PATH}\\{name}",
        0,
        winreg.KEY_SET_VALUE,
    ) as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, manifest_path)


def _read_key(name: str) -> str:
    import winreg

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, f"{REGISTRY_PATH}\\{name}"
        ) as key:
            return str(winreg.QueryValueEx(key, "")[0])
    except FileNotFoundError:
        return ""


def _delete_key(name: str) -> None:
    import winreg

    with contextlib.suppress(FileNotFoundError):
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, f"{REGISTRY_PATH}\\{name}")
